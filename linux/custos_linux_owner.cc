// Linux SDK owner: serialized lifecycle, TPM custody and gocryptfs storage.
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include "custos.h"
#include "custos_linux_hardware.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "mount_namespace.h"

namespace {
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;

bool UUID(std::string_view text) {
  if (text.size() != 36)
    return false;
  for (size_t i = 0; i < text.size(); ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (text[i] != '-')
        return false;
    } else if (!((text[i] >= '0' && text[i] <= '9') ||
                 (text[i] >= 'A' && text[i] <= 'F'))) {
      return false;
    }
  }
  return true;
}

bool Read(int fd, void* bytes, size_t length) {
  auto* cursor = static_cast<char*>(bytes);
  while (length) {
    struct pollfd input{fd, POLLIN | POLLHUP, 0};
    const auto ready = poll(&input, 1, 65000);
    if (ready < 0 && errno == EINTR)
      continue;
    if (ready <= 0)
      return false;
    const auto count = read(fd, cursor, length);
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0)
      return false;
    length -= count;
    cursor += count;
  }
  return true;
}

bool Write(int fd, std::string_view bytes) {
  while (!bytes.empty()) {
    const auto count = write(fd, bytes.data(), bytes.size());
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0)
      return false;
    bytes.remove_prefix(count);
  }
  return true;
}

bool Directory(const fs::path& path, bool create, mode_t mode = 0700) {
  if (create && mkdir(path.c_str(), mode) != 0 && errno != EEXIST)
    return false;
  struct stat info{};
  return lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) &&
         info.st_uid == getuid() && !(info.st_mode & 0077) &&
         fs::canonical(path) == path;
}

bool Mounted(const fs::path& path) {
  struct statfs info{};
  return statfs(path.c_str(), &info) == 0 && info.f_type == FUSE_SUPER_MAGIC;
}

std::string Escaped(const fs::path& path) {
  std::string escaped;
  for (char byte : path.string()) {
    switch (byte) {
      case ' ':
        escaped += "\\040";
        break;
      case '\t':
        escaped += "\\011";
        break;
      case '\n':
        escaped += "\\012";
        break;
      case '\\':
        escaped += "\\134";
        break;
      default:
        escaped += byte;
    }
  }
  return escaped;
}

bool Attached(const fs::path& path) {
  const auto escaped = Escaped(path);
  std::ifstream mounts("/proc/self/mountinfo");
  if (!mounts)
    return true;
  std::string line;
  while (std::getline(mounts, line)) {
    std::istringstream fields(line);
    std::string field;
    for (int i = 0; i < 5; ++i) {
      if (!(fields >> field))
        return true;
    }
    if (field == escaped)
      return true;
  }
  return !mounts.eof();
}

pid_t Launch(const fs::path& executable,
             std::vector<std::string> args,
             std::string_view secret = {}) {
  int input[2];
  if (pipe2(input, O_CLOEXEC) != 0)
    return -1;
  std::vector<char*> argv;
  auto program = executable.string();
  argv.push_back(program.data());
  for (auto& argument : args)
    argv.push_back(argument.data());
  argv.push_back(nullptr);
  const auto parent = getpid();
  const auto child = fork();
  if (child == 0) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent)
      _exit(127);
    const int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0 || dup2(input[0], STDIN_FILENO) < 0 ||
        dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0)
      _exit(127);
    close(input[0]);
    close(input[1]);
    close(null);
    execv(program.c_str(), argv.data());
    _exit(127);
  }
  close(input[0]);
  if (child > 0 && !secret.empty()) {
    Write(input[1], secret);
    Write(input[1], "\n");
  }
  close(input[1]);
  return child;
}

bool Wait(pid_t child, std::chrono::seconds timeout) {
  if (child <= 0)
    return false;
  const auto deadline = Clock::now() + timeout;
  int status = 0;
  while (Clock::now() < deadline) {
    const auto result = waitpid(child, &status, WNOHANG);
    if (result == child)
      return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (result < 0 && errno != EINTR)
      return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  kill(child, SIGKILL);
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
  }
  return false;
}

bool Identity(const fs::path& mount, const std::string& identity, bool create) {
  const auto folder = mount / ".aven-private";
  if (!Directory(folder, create))
    return false;
  const int fd = open((folder / "Identity").c_str(),
                      O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
                          (create ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY),
                      0600);
  if (fd < 0)
    return false;
  struct stat info{};
  bool valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
               info.st_nlink == 1 && info.st_uid == getuid();
  if (create) {
    valid = valid && Write(fd, identity) && fsync(fd) == 0;
  } else {
    std::string stored(identity.size(), '\0');
    valid = valid && info.st_size == static_cast<off_t>(identity.size()) &&
            Read(fd, stored.data(), stored.size()) && stored == identity;
  }
  close(fd);
  return valid;
}

// SDK callbacks receive the coordinator's typed serialization, after
// authentication.
std::optional<std::array<uint8_t, 16>> Operation(const uint8_t* bytes,
                                                 size_t size) {
  if (!bytes || size > 16384)
    return {};
  std::string_view text(reinterpret_cast<const char*>(bytes), size);
  constexpr std::string_view prefix = "\"operation\":[";
  auto start = text.find(prefix);
  if (start == text.npos)
    return {};
  text.remove_prefix(start + prefix.size());
  std::array<uint8_t, 16> result{};
  for (size_t i = 0; i < result.size(); ++i) {
    unsigned value = 0;
    auto parsed =
        std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || value > 255 ||
        parsed.ptr == text.data() + text.size() ||
        *parsed.ptr != (i == 15 ? ']' : ','))
      return {};
    result[i] = value;
    text.remove_prefix(parsed.ptr - text.data() + 1);
  }
  return result;
}

std::string Hex(const uint8_t* bytes, size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string text;
  for (size_t i = 0; i < size; ++i) {
    text += digits[bytes[i] >> 4];
    text += digits[bytes[i] & 15];
  }
  return text;
}

struct Node {
  uint64_t device = 0, inode = 0;
  bool operator==(const Node&) const = default;
};
std::optional<Node> NodeAt(const fs::path& path, bool directory) {
  struct stat st{};
  if (lstat(path.c_str(), &st) || st.st_uid != getuid() ||
      (st.st_mode & 0077) ||
      (directory ? !S_ISDIR(st.st_mode)
                 : (!S_ISREG(st.st_mode) || st.st_nlink != 1)))
    return {};
  return Node{st.st_dev, st.st_ino};
}
bool FlushDirectory(const fs::path& path) {
  int fd = open(path.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
  bool ok = fd >= 0 && fsync(fd) == 0;
  if (fd >= 0)
    close(fd);
  return ok;
}

struct Buffer {
  CustosBuffer value{};
  ~Buffer() { custos_buffer_free(&value); }
};

class Owner {
 public:
  fs::path control, mount, provider;
  std::string identity, mount_source;
  std::array<uint8_t, 16> id{};
  CustosJournal* journal = nullptr;
  CustosLinuxTPM* tpm = nullptr;
  CustosVault* vault = nullptr;
  CustosPrepared* prepared = nullptr;
  CustosHardwareCallbacks hardware{};
  int lease = -1, directory = -1;
  pid_t child = -1;
  Node control_node{}, cipher_node{}, mount_node{};
  uint64_t mount_id = 0;
  unsigned phase = 0;  // 1 creation intent, 2 closed, 3 mounted.
  std::string creation, operation;

  ~Owner() {
    custos_prepared_free(prepared);
    custos_vault_free(vault);
    custos_linux_tpm_close(tpm);
    custos_journal_free(journal);
    if (directory >= 0)
      close(directory);
    if (lease >= 0)
      close(lease);
  }

  bool Roots() const {
    auto c = NodeAt(control, true), d = NodeAt(control / "data", true);
    return c && *c == control_node && d && *d == cipher_node &&
           fs::canonical(control) == control;
  }

  bool State(bool write_state) {
    const auto path = control / "native";
    if (write_state) {
      std::ostringstream out;
      out << "AVLNX002 " << Hex(id.data(), id.size()) << ' ' << creation << ' '
          << operation << ' ' << control_node.device << ' '
          << control_node.inode << ' ' << cipher_node.device << ' '
          << cipher_node.inode << ' ' << mount_node.device << ' '
          << mount_node.inode << ' ' << phase << ' ' << mount_id << '\n';
      std::string temporary = (control / ".native-XXXXXX").string();
      int fd = mkostemp(temporary.data(), O_CLOEXEC);
      if (fd < 0)
        return false;
      bool ok = Write(fd, out.str()) && fsync(fd) == 0;
      close(fd);
      if (!ok || rename(temporary.c_str(), path.c_str()))
        return false;
      return FlushDirectory(control);
    }
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st{};
    if (fd < 0)
      return false;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
              st.st_uid == getuid() && (st.st_mode & 0777) == 0600 &&
              st.st_size > 0 && st.st_size < 512;
    std::string bytes(ok ? st.st_size : 0, '\0');
    ok = ok && Read(fd, bytes.data(), bytes.size());
    close(fd);
    std::istringstream input(bytes);
    std::string magic, vault_id, extra;
    if (!ok ||
        !(input >> magic >> vault_id >> creation >> operation >>
          control_node.device >> control_node.inode >> cipher_node.device >>
          cipher_node.inode >> mount_node.device >> mount_node.inode >> phase >>
          mount_id) ||
        (input >> extra) || magic != "AVLNX002" ||
        vault_id != Hex(id.data(), id.size()) || creation.size() != 32 ||
        operation.size() != 32 || phase < 1 || phase > 3)
      return false;
    return Roots();
  }

  // A receipt's mount ID plus the random vault's kernel source identify
  // custody.
  bool OwnMount() const {
    std::ifstream input("/proc/self/mountinfo");
    std::string line;
    while (std::getline(input, line)) {
      std::istringstream fields(line);
      uint64_t number;
      std::string token;
      if (!(fields >> number))
        return false;
      if (number != mount_id)
        continue;
      for (int field = 0; field < 4; ++field)
        if (!(fields >> token))
          return false;
      if (token != Escaped(mount))
        return false;
      while (fields >> token && token != "-") {
      }
      std::string type, source;
      return (fields >> type >> source) && type == "fuse.gocryptfs" &&
             source == mount_source;
    }
    return false;
  }

  uint64_t MountedId() const {
    int fd =
        open(mount.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
      return 0;
    std::ifstream info("/proc/self/fdinfo/" + std::to_string(fd));
    std::string line;
    uint64_t value = 0;
    while (std::getline(info, line)) {
      if (line.starts_with("mnt_id:")) {
        std::istringstream in(line.substr(7));
        in >> value;
        break;
      }
    }
    close(fd);
    return value;
  }

  uint32_t Open(const uint8_t* key, bool initialize) {
    if (!Roots() || Attached(mount))
      return CUSTOS_BUSY;
    auto m = NodeAt(mount, true);
    if (!m || *m != mount_node || chmod(mount.c_str(), 0700) ||
        !fs::is_empty(mount))
      return CUSTOS_IDENTITY_ERROR;
    std::string secret = Hex(key, 32);
    if (initialize && !Wait(Launch(provider,
                                   {"-q", "-init", "-passfile", "/dev/stdin",
                                    (control / "data").string()},
                                   secret),
                            std::chrono::seconds(60))) {
      explicit_bzero(secret.data(), secret.size());
      return CUSTOS_ADAPTER_ERROR;
    }
    child =
        Launch(provider,
               {"-q", "-fg", "-noexec", "-fsname", mount_source, "-passfile",
                "/dev/stdin", (control / "data").string(), mount.string()},
               secret);
    explicit_bzero(secret.data(), secret.size());
    const auto deadline = Clock::now() + std::chrono::seconds(60);
    while (child > 0 && !Mounted(mount) && Clock::now() < deadline) {
      int status = 0;
      if (waitpid(child, &status, WNOHANG) == child) {
        child = -1;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (child <= 0 || !Mounted(mount))
      return CUSTOS_ADAPTER_ERROR;
    mount_id = MountedId();
    if (!mount_id || !OwnMount())
      return CUSTOS_IDENTITY_ERROR;
    phase = 3;
    if (!State(true))
      return CUSTOS_ADAPTER_ERROR;
    if (!Identity(mount, identity, initialize))
      return CUSTOS_IDENTITY_ERROR;
    return CUSTOS_OK;
  }

  bool FlushData() const {
    int fd = open((control / "data").c_str(),
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    bool ok = fd >= 0 && syncfs(fd) == 0 && fsync(fd) == 0;
    if (fd >= 0)
      close(fd);
    return ok;
  }

  uint32_t Seal() {
    if (!Roots())
      return CUSTOS_IDENTITY_ERROR;
    if (Attached(mount)) {
      if (!mount_id || !OwnMount())
        return CUSTOS_IDENTITY_ERROR;
      int fd = open(mount.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (fd >= 0) {
        bool flushed = syncfs(fd) == 0;
        close(fd);
        if (!flushed)
          return CUSTOS_ADAPTER_ERROR;
      } else if (errno != ENOTCONN)
        return CUSTOS_ADAPTER_ERROR;
      if (!Wait(Launch("/usr/bin/fusermount3", {"-u", mount.string()}),
                std::chrono::seconds(5)))
        return CUSTOS_BUSY;
    }
    if (Attached(mount))
      return CUSTOS_BUSY;
    auto m = NodeAt(mount, true);
    if (!m || *m != mount_node || chmod(mount.c_str(), 0700) ||
        !fs::is_empty(mount) || chmod(mount.c_str(), 0000))
      return CUSTOS_IDENTITY_ERROR;
    if (child > 0) {
      if (!Wait(child, std::chrono::seconds(5)))
        return CUSTOS_ADAPTER_ERROR;
      child = -1;
    }
    phase = 2;
    mount_id = 0;
    return FlushData() && State(true) ? CUSTOS_OK : CUSTOS_ADAPTER_ERROR;
  }

  static uint32_t Backend(void* context,
                          uint32_t command,
                          const uint8_t* vault_id,
                          const uint8_t* record,
                          size_t record_size,
                          const uint8_t* key,
                          size_t key_size,
                          uint8_t* out,
                          size_t capacity,
                          size_t* written) noexcept {
    try {
      auto& self = *static_cast<Owner*>(context);
      *written = 0;
      if (memcmp(self.id.data(), vault_id, 16))
        return CUSTOS_IDENTITY_ERROR;
      if (command == CUSTOS_BACKEND_ACQUIRE)
        return self.lease >= 0 ? CUSTOS_OK : CUSTOS_BUSY;
      if (command == CUSTOS_BACKEND_RELEASE)
        return CUSTOS_OK;  // Process owns the lease through cleanup.
      if (command >= CUSTOS_BACKEND_PREPARE_MIGRATION)
        return CUSTOS_UNAVAILABLE;
      auto op = Operation(record, record_size);
      if (!op)
        return CUSTOS_INVALID;
      self.operation = Hex(op->data(), op->size());
      if (command == CUSTOS_BACKEND_SEAL)
        return self.Seal();
      if (!key || key_size != 32)
        return CUSTOS_INVALID;
      if (command == CUSTOS_BACKEND_CREATE) {
        if (self.phase)
          return CUSTOS_CONFLICT;
        self.creation = self.operation;
        self.phase = 1;
        if (!self.State(true))
          return CUSTOS_ADAPTER_ERROR;
        return self.Open(key, true);
      }
      if (command == CUSTOS_BACKEND_RECOVER) {
        if (!self.State(false))
          return CUSTOS_IDENTITY_ERROR;
        self.operation = Hex(op->data(), op->size());
        // Unknown/partial creations remain intact for explicit recovery.
        auto sealed = self.Seal();
        if (sealed != CUSTOS_OK)
          return sealed;
        auto opened = self.Open(key, false);
        return opened == CUSTOS_OK ? self.Seal() : opened;
      }
      if (command != CUSTOS_BACKEND_OPEN)
        return CUSTOS_INVALID;
      auto opened = self.Open(key, false);
      if (opened != CUSTOS_OK)
        return opened;
      const auto path = self.mount.string();
      if (path.size() > capacity)
        return CUSTOS_INVALID;
      memcpy(out, path.data(), path.size());
      *written = path.size();
      return CUSTOS_OK;
    } catch (...) {
      return CUSTOS_ADAPTER_ERROR;
    }
  }
  static uint32_t JournalRead(void* context,
                              uint32_t previous,
                              uint8_t* out,
                              size_t capacity,
                              size_t* written) {
    Buffer buffer;
    auto result = custos_journal_read(
        static_cast<Owner*>(context)->journal, previous, &buffer.value);
    *written = 0;
    if (result != CUSTOS_OK)
      return result;
    if (buffer.value.len > capacity)
      return CUSTOS_INVALID;
    memcpy(out, buffer.value.data, buffer.value.len);
    *written = buffer.value.len;
    return CUSTOS_OK;
  }
  static uint32_t JournalCAS(void* context,
                             const uint8_t* expected,
                             size_t size,
                             const uint8_t* next,
                             size_t length) {
    return custos_journal_cas(static_cast<Owner*>(context)->journal,
                                   expected, size, next, length);
  }

  uint32_t Initialize(bool create) {
    if (!Directory(control, false) || !mount.is_absolute() ||
        fs::canonical(mount.parent_path()) != mount.parent_path())
      return CUSTOS_INVALID;
    directory =
        open(control.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
    lease =
        openat(directory, "lease",
               O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    struct stat st{};
    if (lease < 0 || fstat(lease, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != getuid() || st.st_nlink != 1 ||
        (st.st_mode & 0777) != 0600 || flock(lease, LOCK_EX | LOCK_NB))
      return CUSTOS_BUSY;
    if (create) {
      if (mkdir((control / "data").c_str(), 0700) || mkdir(mount.c_str(), 0700))
        return CUSTOS_CONFLICT;
      auto c = NodeAt(control, true), d = NodeAt(control / "data", true),
           m = NodeAt(mount, true);
      if (!c || !d || !m || !FlushDirectory(control) ||
          !FlushDirectory(mount.parent_path()))
        return CUSTOS_IDENTITY_ERROR;
      control_node = *c;
      cipher_node = *d;
      mount_node = *m;
    } else if (!State(false))
      return CUSTOS_IDENTITY_ERROR;
    const auto path = (control / "journal.sqlite").string();
    auto result = custos_journal_open(
        reinterpret_cast<const uint8_t*>(path.data()), path.size(), &journal);
    if (result != CUSTOS_OK)
      return result;
    result = custos_linux_tpm_open(directory, journal, &tpm);
    if (result != CUSTOS_OK)
      return result;
    hardware = custos_linux_tpm_callbacks(tpm);
    return CUSTOS_OK;
  }
  CustosHardwareRequest Request(uint32_t op) {
    return {op, 1, 3, 3, 3, 1, 300, static_cast<uint64_t>(time(nullptr))};
  }
  uint32_t Authenticate(uint32_t op,
                        std::string_view password,
                        std::string_view auxiliary = {}) {
    auto request = Request(op);
    Buffer out;
    return custos_hardware_command(
        vault, &hardware, &request,
        reinterpret_cast<const uint8_t*>(password.data()), password.size(),
        reinterpret_cast<const uint8_t*>(auxiliary.data()), auxiliary.size(),
        &out.value);
  }
  uint32_t Command(uint32_t op) {
    Buffer out;
    return custos_command(vault, op, nullptr, 0, nullptr, 0, &out.value);
  }
};

bool Outside(const fs::path& path, const fs::path& forbidden) {
  auto relative = path.lexically_relative(forbidden);
  return !relative.empty() && *relative.begin() == "..";
}
std::optional<std::string> RecoveryFile(const fs::path& path,
                                        const fs::path& forbidden,
                                        CustosBuffer* kit) {
  if (!path.is_absolute() ||
      fs::canonical(path.parent_path()) != path.parent_path() ||
      !Outside(path, forbidden))
    return {};
  int fd = open(path.c_str(),
                O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC |
                    (kit ? O_RDWR | O_CREAT | O_EXCL : O_RDONLY),
                0600);
  if (fd < 0)
    return {};
  struct stat st{};
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
            st.st_uid == getuid() && !(st.st_mode & 0077);
  if (kit)
    ok = ok &&
         Write(fd, std::string_view(reinterpret_cast<char*>(kit->data),
                                    kit->len)) &&
         fsync(fd) == 0 && FlushDirectory(path.parent_path()) &&
         lseek(fd, 0, SEEK_SET) == 0;
  std::string saved(90, '\0');
  char extra;
  ok = ok && Read(fd, saved.data(), saved.size()) && read(fd, &extra, 1) == 0;
  close(fd);
  if (!ok) {
    explicit_bzero(saved.data(), saved.size());
    return {};
  }
  return saved;
}

int Run(int argc, char** argv) {
  if (argc != 8 ||
      (std::string_view(argv[1]) != "create" &&
       std::string_view(argv[1]) != "open" &&
       std::string_view(argv[1]) != "recover") ||
      !UUID(argv[4]))
    return 2;
  const auto prefix =
      custos::MountNamespace(std::getenv("CUSTOS_MOUNT_NAMESPACE"));
  if (!prefix)
    return 2;
  umask(0077);
  prctl(PR_SET_DUMPABLE, 0);
  signal(SIGPIPE, SIG_IGN);
  Owner self;
  self.control = argv[2];
  self.mount = argv[3];
  self.identity = argv[5];
  self.provider = fs::canonical("/proc/self/exe").parent_path() / "gocryptfs";
  std::string compact;
  for (char c : std::string_view(argv[4]))
    if (c != '-')
      compact += c;
  for (size_t i = 0; i < 16; ++i) {
    unsigned value = 0;
    auto part = std::string_view(compact).substr(i * 2, 2);
    if (std::from_chars(part.data(), part.data() + 2, value, 16).ec !=
        std::errc{})
      return 2;
    self.id[i] = value;
  }
  self.mount_source =
      std::string(*prefix) + ":" + Hex(self.id.data(), self.id.size());
  const bool create = std::string_view(argv[1]) == "create";
  auto result = self.Initialize(create);
  std::array<char, 1024> secret{};
  if (mlock(secret.data(), secret.size()))
    return 4;
  std::array<unsigned char, 2> size{};
  bool valid = Read(STDIN_FILENO, size.data(), size.size());
  size_t length = size[0] * 256 + size[1];
  valid = valid && length > 0 && length <= secret.size() &&
          Read(STDIN_FILENO, secret.data(), length);
  if (!valid)
    result = CUSTOS_INVALID;
  std::string_view password(secret.data(), valid ? length : 0);
  CustosCallbacks callbacks{
      1, &self, Owner::JournalRead, Owner::JournalCAS, Owner::Backend, nullptr};
  if (result == CUSTOS_OK && create) {
    auto request = self.Request(0);
    result = custos_prepare_hardware(
        self.id.data(), &request,
        reinterpret_cast<const uint8_t*>(password.data()), password.size(),
        &self.hardware, &self.prepared);
    Buffer kit, id;
    if (result == CUSTOS_OK)
      result =
          custos_prepared_export(self.prepared, &kit.value, &id.value);
    if (result == CUSTOS_OK) {
      auto saved = RecoveryFile(argv[6], argv[7], &kit.value);
      if (!saved)
        result = CUSTOS_CONFIRM_RECOVERY;
      else {
        result = custos_create(
            self.prepared, reinterpret_cast<const uint8_t*>(saved->data()),
            saved->size(), &callbacks, &self.vault);
        explicit_bzero(saved->data(), saved->size());
      }
    }
  } else if (result == CUSTOS_OK) {
    result = custos_load(self.id.data(), &callbacks, &self.vault);
    if (result == CUSTOS_OK && std::string_view(argv[1]) == "recover") {
      auto saved = RecoveryFile(argv[6], argv[7], nullptr);
      if (!saved)
        result = CUSTOS_INVALID;
      else {
        result = self.Authenticate(6, password, *saved);
        explicit_bzero(saved->data(), saved->size());
      }
    }
  }
  if (result == CUSTOS_OK)
    result = self.Authenticate(9, password);
  explicit_bzero(secret.data(), secret.size());
  munlock(secret.data(), secret.size());
  if (result != CUSTOS_OK) {
    Write(STDOUT_FILENO, "ERROR " + std::to_string(result) + "\n");
    // A failed admission never grants access; retain custody until consumers
    // leave.
  } else {
    Write(STDOUT_FILENO, "READY\n");
    for (;;) {
      struct pollfd input{STDIN_FILENO, POLLIN | POLLHUP, 0};
      while (poll(&input, 1, -1) < 0 && errno == EINTR) {
      }
      char request = 0;
      if (!Read(STDIN_FILENO, &request, 1) || request == 'S')
        break;
      if (request != 'B' || self.Command(CUSTOS_BEGIN_LOCK) != CUSTOS_OK) {
        result = CUSTOS_INVALID;
        break;
      }
    }
  }
  if (self.vault && custos_status(self.vault) == CUSTOS_UNLOCKED)
    self.Command(CUSTOS_BEGIN_LOCK);
  while (self.child > 0 && self.mount_id && Attached(self.mount)) {
    auto sealed = self.vault && custos_status(self.vault) == CUSTOS_SEALING
                      ? self.Command(CUSTOS_FINISH_LOCK)
                      : self.Seal();
    if (sealed == CUSTOS_OK)
      break;
    Write(STDOUT_FILENO, "BUSY\n");
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
  if (result == CUSTOS_OK && !Attached(self.mount))
    Write(STDOUT_FILENO, "SEALED\n");
  return result == CUSTOS_OK ? 0 : 5;
}
}  // namespace
int main(int argc, char** argv) {
  try {
    return Run(argc, argv);
  } catch (...) {
    Write(STDOUT_FILENO, "ERROR 1\n");
    return 3;
  }
}

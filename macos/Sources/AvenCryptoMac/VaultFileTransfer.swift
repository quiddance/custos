import CryptoKit
import Darwin
import Foundation

public enum VaultFileTransfer {
  public static func copy(from source: URL, to destination: URL) throws {
    guard destination.resolvingSymlinksInPath().path == destination.standardizedFileURL.path,
      try FileManager.default.contentsOfDirectory(atPath: destination.path).isEmpty
    else { throw VaultError.unsafePath }
    let original = try manifest(source)
    for entry in try FileManager.default.contentsOfDirectory(
      at: source, includingPropertiesForKeys: nil)
    where !isVolumeMetadata(entry, root: source)
      && entry.lastPathComponent != ".metadata_never_index"
    {
      try FileManager.default.copyItem(
        at: entry, to: destination.appendingPathComponent(entry.lastPathComponent))
    }
    guard try manifest(destination) == original, try manifest(source) == original else {
      throw VaultError.invalidData
    }
    guard
      let files = FileManager.default.enumerator(at: destination, includingPropertiesForKeys: nil)
    else { throw VaultError.unsafePath }
    for case let file as URL in files {
      var info = stat()
      guard lstat(file.path, &info) == 0 else { throw VaultError.unsafePath }
      let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else { throw VaultError.unsafePath }
      defer { Darwin.close(fd) }
      guard fsync(fd) == 0 else { throw VaultError.unavailable }
      if info.st_mode & S_IFMT == S_IFREG, fcntl(fd, F_FULLFSYNC) != 0 {
        throw VaultError.unavailable
      }
    }
    let fd = Darwin.open(destination.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { throw VaultError.unsafePath }
    defer { Darwin.close(fd) }
    guard fsync(fd) == 0 else { throw VaultError.unavailable }
  }
  public static func manifest(_ root: URL) throws -> [String: Data] {
    var rootInfo = stat()
    guard lstat(root.path, &rootInfo) == 0, rootInfo.st_mode & S_IFMT == S_IFDIR,
      let canonical = realpath(root.path, nil)
    else { throw VaultError.unsafePath }
    defer { free(canonical) }
    // Directory enumeration emits physical paths for macOS /var aliases.
    let root = URL(fileURLWithPath: String(cString: canonical), isDirectory: true)
    var failure: Error?
    guard
      let files = FileManager.default.enumerator(
        at: root, includingPropertiesForKeys: nil,
        errorHandler: { _, error in
          failure = error
          return false
        })
    else { throw VaultError.unsafePath }
    var result = [String: Data]()
    for case let file as URL in files {
      if isVolumeMetadata(file, root: root) {
        files.skipDescendants()
        continue
      }
      guard file.path.hasPrefix(root.path + "/") else { throw VaultError.unsafePath }
      let name = String(file.path.dropFirst(root.path.count + 1))
      if name == ".metadata_never_index" { continue }
      var info = stat()
      guard lstat(file.path, &info) == 0 else { throw VaultError.unsafePath }
      if info.st_mode & S_IFMT == S_IFDIR {
        result[name] = Data()
        continue
      }
      guard info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1 else {
        throw VaultError.unsafePath
      }
      let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else { throw VaultError.unsafePath }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
      defer { try? handle.close() }
      var opened = stat()
      guard fstat(fd, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino,
        opened.st_mode & S_IFMT == S_IFREG, opened.st_nlink == 1
      else { throw VaultError.unsafePath }
      var digest = SHA256()
      while let bytes = try handle.read(upToCount: 1024 * 1024), !bytes.isEmpty {
        digest.update(data: bytes)
      }
      result[name] = Data(digest.finalize())
    }
    if let failure { throw failure }
    return result
  }
  private static func isVolumeMetadata(_ file: URL, root: URL) -> Bool {
    guard file.deletingLastPathComponent().path == root.path,
      [".fseventsd", ".Spotlight-V100", ".Trashes", ".TemporaryItems", ".DocumentRevisions-V100"]
        .contains(file.lastPathComponent)
    else { return false }
    var volume = stat()
    var parent = stat()
    var item = stat()
    return lstat(root.path, &volume) == 0
      && lstat(root.deletingLastPathComponent().path, &parent) == 0
      && volume.st_dev != parent.st_dev && lstat(file.path, &item) == 0 && item.st_uid == 0
      && item.st_mode & S_IFMT == S_IFDIR
  }
}

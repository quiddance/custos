import Darwin
import Foundation

enum VaultFailure: Error { case invalidInput, command, identityChanged }

func event(_ phase: String, _ values: [String: Any] = [:]) {
  var message = values
  message["phase"] = phase
  if let bytes = try? JSONSerialization.data(withJSONObject: message) {
    let line = bytes + Data([10])
    line.withUnsafeBytes { buffer in
      if let base = buffer.baseAddress { _ = Darwin.write(STDOUT_FILENO, base, buffer.count) }
    }
  }
}

func command(_ arguments: [String], key: Data? = nil) throws -> (Int32, Data) {
  guard let verb = arguments.first,
    ["create", "attach", "info", "isencrypted", "detach"].contains(verb),
    !arguments.contains("-agentpass")
  else { throw VaultFailure.invalidInput }
  if verb == "create" || verb == "attach" {
    guard let key, key.last == 0, arguments.contains("-stdinpass") else {
      throw VaultFailure.invalidInput
    }
  } else if key != nil {
    throw VaultFailure.invalidInput
  }
  let process = Process()
  let exited = GuardianExit(process)
  let output = Pipe()
  let input = Pipe()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
  process.arguments = arguments
  process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
  process.standardInput = key == nil ? FileHandle.nullDevice : input
  process.standardOutput = output
  process.standardError = FileHandle.nullDevice
  try process.run()
  let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
  DispatchQueue.global().asyncAfter(deadline: .now() + 30, execute: timeout)
  let killTimeout = DispatchWorkItem {
    if process.isRunning { kill(process.processIdentifier, SIGKILL) }
  }
  DispatchQueue.global().asyncAfter(deadline: .now() + 35, execute: killTimeout)
  defer {
    timeout.cancel()
    killTimeout.cancel()
  }
  defer {
    if process.isRunning {
      process.terminate()
      try? exited.wait(timeout: 40)
    }
  }
  if let key {
    input.fileHandleForWriting.write(key)
    try input.fileHandleForWriting.close()
  }
  var result = Data()
  var exceeded = false
  while let bytes = try output.fileHandleForReading.read(upToCount: 16 * 1024), !bytes.isEmpty {
    if result.count + bytes.count > 256 * 1024 {
      exceeded = true
      process.terminate()
    } else if !exceeded {
      result.append(bytes)
    }
  }
  try exited.wait(timeout: 40)
  guard !exceeded else { throw VaultFailure.command }
  return (process.terminationStatus, result)
}

func attachedImages() throws -> [[String: Any]] {
  let inventory = try command(["info", "-plist"])
  guard inventory.0 == 0,
    let list = try PropertyListSerialization.propertyList(from: inventory.1, format: nil)
      as? [String: Any],
    let images = list["images"] as? [[String: Any]]
  else { throw VaultFailure.command }
  return images
}

func entities(_ image: URL) throws -> [[String: Any]]? {
  try attachedImages().first { $0["image-path"] as? String == image.path }?["system-entities"]
    as? [[String: Any]]
}

func disk(_ entities: [[String: Any]]) -> String? {
  entities.compactMap { $0["dev-entry"] as? String }.first {
    $0.range(of: "^/dev/disk[0-9]+$", options: .regularExpression) != nil
  }
}

func unmountedDisk(_ entries: [[String: Any]]) -> String? {
  guard entries.allSatisfy({ $0["mount-point"] == nil }) else { return nil }
  return disk(entries)
}

func seal(_ image: URL, mount: URL, originalImage: [UInt64], filesystem: UInt64, owner: Int32) {
  let started = Date()
  var reportedBusy = false
  var withdrawnDevice: String?
  while true {
    do {
      guard let attached = try entities(image) else {
        event("sealed", ["completion": "absent"])
        return
      }
      guard try identity(image) == originalImage, let device = disk(attached) else {
        throw VaultFailure.identityChanged
      }
      let normal = getppid() == owner
      if let withdrawnDevice {
        guard unmountedDisk(attached) == withdrawnDevice, device == withdrawnDevice,
          try identity(mount)[0] != filesystem
        else { throw VaultFailure.identityChanged }
      } else {
        guard attached.contains(where: { $0["mount-point"] as? String == mount.path }),
          try identity(mount)[0] == filesystem
        else { throw VaultFailure.identityChanged }
        // Normal unmount retains the kernel's busy-file and flush checks without waiting on DA clients.
        if normal, unmount(mount.path, 0) == 0 {
          withdrawnDevice = device
          guard let current = try entities(image), unmountedDisk(current) == device,
            try identity(image) == originalImage
          else { throw VaultFailure.identityChanged }
        }
      }
      let detach = try command(normal ? ["detach", device] : ["detach", "-force", device])
      if detach.0 == 0 {
        event("sealed", ["completion": normal ? "normal" : "forced"])
        return
      }
    } catch {
      // Keep custody of an attached image when an inventory query temporarily fails.
    }
    if !reportedBusy, Date().timeIntervalSince(started) >= 20 {
      reportedBusy = true
      event("busy")
    }
    Thread.sleep(forTimeInterval: 0.5)
  }
}

func retainUncertainCustody(_ image: URL, mount: URL, originalImage: [UInt64], owner: Int32) {
  event("uncertain")
  while true {
    do {
      guard try identity(image) == originalImage else { throw VaultFailure.identityChanged }
      guard let attached = try entities(image) else { return }
      if attached.contains(where: { $0["mount-point"] as? String == mount.path }),
        disk(attached) != nil
      {
        let filesystem = try identity(mount)[0]
        guard filesystem != (try identity(mount.deletingLastPathComponent())[0]) else {
          throw VaultFailure.identityChanged
        }
        seal(
          image, mount: mount, originalImage: originalImage, filesystem: filesystem, owner: owner)
        return
      }
    } catch {}
    Thread.sleep(forTimeInterval: 0.5)
  }
}

func password() throws -> Data {
  var bytes = Data()
  while let next = try FileHandle.standardInput.read(upToCount: 1), !next.isEmpty {
    if next[0] == 0 {
      guard let string = String(data: bytes, encoding: .ascii),
        Data(base64Encoded: string)?.count == 32
      else { throw VaultFailure.invalidInput }
      return bytes + Data([0])
    }
    guard bytes.count < 128 else { throw VaultFailure.invalidInput }
    bytes.append(next)
  }
  throw VaultFailure.invalidInput
}

func identity(_ url: URL) throws -> [UInt64] {
  let values = try FileManager.default.attributesOfItem(atPath: url.path)
  guard let device = values[.systemNumber] as? NSNumber,
    let inode = values[.systemFileNumber] as? NSNumber
  else { throw VaultFailure.invalidInput }
  return [device.uint64Value, inode.uint64Value]
}

func canonical(_ url: URL, creating: Bool = false) throws -> URL {
  let base = creating ? url.deletingLastPathComponent() : url
  guard let resolved = realpath(base.path, nil) else { throw VaultFailure.invalidInput }
  defer { free(resolved) }
  let value = URL(fileURLWithPath: String(cString: resolved))
  return creating ? value.appendingPathComponent(url.lastPathComponent) : value
}

func creationArguments(volumeName: String, path: String) throws -> [String] {
  let bytes = volumeName.utf8
  func alphanumeric(_ c: UInt8) -> Bool {
    (48...57).contains(c) || (65...90).contains(c) || (97...122).contains(c)
  }
  guard (1...32).contains(bytes.count),
    let first = bytes.first, let last = bytes.last, alphanumeric(first), alphanumeric(last),
    bytes.allSatisfy({ alphanumeric($0) || $0 == 32 || $0 == 45 || $0 == 95 })
  else { throw VaultFailure.invalidInput }
  return [
    "create", "-size", "1t", "-type", "SPARSEBUNDLE", "-fs", "APFS", "-volname", volumeName,
    "-encryption", "AES-256", "-stdinpass", path,
  ]
}

func run(volumeName: String) throws {
  signal(SIGPIPE, SIG_IGN)
  var limit = rlimit(rlim_cur: 0, rlim_max: 0)
  guard setrlimit(RLIMIT_CORE, &limit) == 0 else { throw VaultFailure.command }
  let args = Array(CommandLine.arguments.dropFirst())
  guard args.count == 2 || args.count == 4 || args.count == 5,
    ["create", "attach", "seal"].contains(args[0])
  else { throw VaultFailure.invalidInput }
  let suppliedImage = URL(fileURLWithPath: args[1]).standardizedFileURL
  guard suppliedImage.path.hasPrefix("/"), suppliedImage.pathExtension == "sparsebundle",
    suppliedImage.resolvingSymlinksInPath().path == suppliedImage.path
  else { throw VaultFailure.invalidInput }
  let image = try canonical(suppliedImage, creating: args[0] == "create")
  if args[0] == "seal" {
    guard args.count == 5, let filesystem = UInt64(args[3]), let owner = Int32(args[4]),
      owner > 1, getppid() == owner
    else { throw VaultFailure.invalidInput }
    let suppliedMount = URL(fileURLWithPath: args[2]).standardizedFileURL
    guard suppliedMount.resolvingSymlinksInPath().path == suppliedMount.path else {
      throw VaultFailure.invalidInput
    }
    let mount = try canonical(suppliedMount)
    seal(
      image, mount: mount, originalImage: try identity(image), filesystem: filesystem, owner: owner)
    return
  }
  var key = try password()
  defer { key.resetBytes(in: key.startIndex..<key.endIndex) }
  if args[0] == "create" {
    guard args.count == 2, !FileManager.default.fileExists(atPath: image.path) else {
      throw VaultFailure.invalidInput
    }
    let result = try command(
      creationArguments(volumeName: volumeName, path: image.path), key: key)
    guard result.0 == 0 else { throw VaultFailure.command }
    event("created")
    return
  }
  guard args.count == 4, let owner = Int32(args[3]), owner > 1, getppid() == owner else {
    throw VaultFailure.invalidInput
  }
  let suppliedMount = URL(fileURLWithPath: args[2]).standardizedFileURL
  guard suppliedMount.path.hasPrefix("/"),
    suppliedMount.resolvingSymlinksInPath().path == suppliedMount.path
  else {
    throw VaultFailure.invalidInput
  }
  let mount = try canonical(suppliedMount)
  let originalImage = try identity(image)
  if let attached = try entities(image) {
    // An interrupted detach can leave the known image attached without any mounted volumes.
    guard let device = unmountedDisk(attached), try identity(image) == originalImage else {
      throw VaultFailure.invalidInput
    }
    guard try command(["detach", device]).0 == 0,
      try entities(image) == nil, try identity(image) == originalImage
    else { throw VaultFailure.command }
  }
  let encrypted = try command(["isencrypted", "-plist", image.path])
  guard encrypted.0 == 0,
    let encryption = try PropertyListSerialization.propertyList(from: encrypted.1, format: nil)
      as? [String: Any],
    encryption["encrypted"] as? Bool == true
  else { throw VaultFailure.invalidInput }
  var attachedSuccessfully = false
  do {
    attachedSuccessfully =
      try command(
        [
          "attach", "-nobrowse", "-noautoopen", "-owners", "on", "-mountpoint", mount.path,
          "-stdinpass", "-plist", image.path,
        ], key: key
      ).0 == 0
  } catch {}
  key.resetBytes(in: key.startIndex..<key.endIndex)
  // Inventory is the recovery path even if the attach response could not be decoded.
  var mounted: [[String: Any]]?
  while mounted == nil {
    do {
      mounted = try entities(image)
      if mounted == nil { throw VaultFailure.invalidInput }
    } catch VaultFailure.invalidInput { throw VaultFailure.command } catch {}
    if mounted == nil { Thread.sleep(forTimeInterval: 0.1) }
  }
  guard let mounted, mounted.contains(where: { $0["mount-point"] as? String == mount.path }),
    let device = disk(mounted)
  else {
    retainUncertainCustody(image, mount: mount, originalImage: originalImage, owner: owner)
    throw VaultFailure.identityChanged
  }
  let mountedDevice: UInt64
  do { mountedDevice = try identity(mount)[0] } catch {
    retainUncertainCustody(image, mount: mount, originalImage: originalImage, owner: owner)
    throw error
  }
  if !attachedSuccessfully {
    seal(image, mount: mount, originalImage: originalImage, filesystem: mountedDevice, owner: owner)
    throw VaultFailure.command
  }
  event("ready", ["device": device, "filesystem": mountedDevice])
  // The parent alone keeps this pipe open; a crash closes it too.
  do { while let bytes = try FileHandle.standardInput.read(upToCount: 1), !bytes.isEmpty {} } catch
  {}
  seal(image, mount: mount, originalImage: originalImage, filesystem: mountedDevice, owner: owner)
}

public func runVaultGuardian(volumeName: String = "Custos Vault") {
  do { try run(volumeName: volumeName) } catch {
    event("failed")
    exit(1)
  }
}

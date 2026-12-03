import Darwin
import Foundation

actor APFSBackend {
  struct Receipt: Codable {
    var version = 1
    let vault: UUID
    let creation: [UInt8]
    let imageIdentity: [UInt64]
    let container: String
    let containerIdentity: [UInt64]
    var sealed: Bool
    var completion: [UInt8]?
  }
  struct CreationIntent: Codable {
    var version = 1
    let vault: UUID
    let operation: [UInt8]
    let container: String
    let identity: [UInt64]
  }
  let id: UUID
  let root: URL
  let mountpoint: URL
  let helper: URL
  private var lease: Int32 = -1
  private var volume: APFSVolume?
  private var mount: VaultMount?
  private var receipt: Receipt?
  private var intent: CreationIntent?
  private var freshSealingProof = false
  private var relocating = false
  private var relocationAllowed = false

  func allowRelocatedRecovery() throws {
    guard lease == -1, volume == nil else { throw VaultError.busy }
    relocationAllowed = true
  }

  func endRelocatedRecovery() { relocationAllowed = false }

  init(id: UUID, root: URL, mountpoint: URL, helper: URL) {
    self.id = id
    self.root = root
    self.mountpoint = mountpoint
    self.helper = helper
  }
  var image: URL {
    root.appendingPathComponent(receipt?.container ?? intent?.container ?? "uninitialised")
      .appendingPathComponent("Data.sparsebundle")
  }
  private var intentURL: URL { root.appendingPathComponent("creation.json") }
  private var receiptURL: URL { root.appendingPathComponent("resource.json") }

  func acquire(retiring: Bool = false) throws {
    guard lease == -1 else { throw VaultError.busy }
    try Self.privateDirectory(root)
    let path = root.appendingPathComponent("owner.lock")
    let fd = Darwin.open(path.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw VaultError.unsafePath }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      flock(fd, LOCK_EX | LOCK_NB) == 0
    else {
      Darwin.close(fd)
      throw VaultError.busy
    }
    lease = fd
    do {
      if FileManager.default.fileExists(atPath: intentURL.path) {
        intent = try JSONDecoder().decode(
          CreationIntent.self, from: Self.read(intentURL, limit: 4096))
        guard let intent, intent.version == 1, intent.vault == id, intent.operation.count == 16
        else { throw VaultError.unsafePath }
        if relocationAllowed {
          try validateContainer(
            intent.container, identity: identity(root.appendingPathComponent(intent.container)))
        } else {
          try validateContainer(intent.container, identity: intent.identity)
        }
      }
      if FileManager.default.fileExists(atPath: receiptURL.path) {
        receipt = try JSONDecoder().decode(Receipt.self, from: Self.read(receiptURL, limit: 4096))
        if relocationAllowed {
          guard let original = receipt, original.version == 1, original.vault == id,
            original.creation.count == 16, let creation = intent,
            creation.container == original.container, creation.operation == original.creation
          else { throw VaultError.unsafePath }
          let containerID = try identity(root.appendingPathComponent(original.container))
          try validateContainer(original.container, identity: containerID)
          let imageID = try identity(image)
          relocating =
            containerID != original.containerIdentity || imageID != original.imageIdentity
          receipt = Receipt(
            vault: id, creation: original.creation, imageIdentity: imageID,
            container: original.container, containerIdentity: containerID, sealed: false,
            completion: nil)
          intent = CreationIntent(
            vault: id, operation: creation.operation,
            container: creation.container, identity: containerID)
          try validateResource()
        } else if retiring {
          try validateResource(allowMissingImage: true)
        } else {
          try validateResource()
        }
      }
      freshSealingProof = false
    } catch {
      Darwin.close(fd)
      lease = -1
      receipt = nil
      intent = nil
      throw error
    }
  }
  func release() {
    // Releasing custody never asserts sealing; the guardian retains any live mount.
    if lease >= 0 {
      Darwin.close(lease)
      lease = -1
    }
  }
  func operation(_ operation: UInt32, record: Data, key: Data?) async throws -> Data {
    guard lease >= 0 else { throw VaultError.unavailable }
    switch operation {
    case 2:
      guard let key, key.count == 32 else { throw VaultError.invalidData }
      let current = try Self.operationID(record)
      if let receipt {
        guard receipt.creation == current else { throw VaultError.unsafePath }
        try validateResource()
      } else {
        if intent == nil {
          let name = "Container-" + UUID().uuidString
          let folder = root.appendingPathComponent(name)
          guard mkdir(folder.path, 0o700) == 0 else { throw VaultError.unsafePath }
          let created = CreationIntent(
            vault: id, operation: current, container: name, identity: try identity(folder))
          try persist(JSONEncoder().encode(created), at: intentURL)
          intent = created
        }
        guard let intent, intent.operation == current else { throw VaultError.unsafePath }
        try validateContainer(intent.container, identity: intent.identity)
        if !FileManager.default.fileExists(atPath: image.path) {
          try await APFSVolume.create(image, key: key, helper: helper)
        }
        // The durable operation-bound private directory is preserved on failure.
        // Recovery must also prove its derived key opens this exact image.
        receipt = Receipt(
          vault: id, creation: current, imageIdentity: try identity(image),
          container: intent.container, containerIdentity: intent.identity, sealed: false,
          completion: nil)
        try persistReceipt()
      }
      try await verifyAndSeal(key, operation: Self.operationID(record))
    case 3:
      guard let key else { throw VaultError.invalidData }
      try await open(key)
      guard let mount else { throw VaultError.unavailable }
      return Data(mount.directory.path.utf8)
    case 4:
      try await seal(operation: Self.operationID(record))
    case 5:
      guard let key else { throw VaultError.invalidData }
      try await verifyAndSeal(key, operation: Self.operationID(record))
    default:
      throw VaultError.unavailable
    }
    return Data()
  }
  func mounted() async throws -> VaultMount {
    guard let mount, let volume, await volume.isMounted() else { throw VaultError.unavailable }
    return mount
  }
  func isSealed() -> Bool { freshSealingProof && receipt?.sealed == true && volume == nil }

  func copyContents(to destination: URL) async throws {
    let current = try await mounted()
    try validateResource()
    try VaultFileTransfer.copy(from: current.directory, to: destination)
    _ = try await mounted()
  }
  func prepareRetirement() throws -> VaultRetirement {
    guard isSealed(), let receipt, let operation = receipt.completion else { throw VaultError.busy }
    try validateResource()
    let value = VaultRetirement(
      vault: id, storage: root, storageIdentity: try identity(root),
      imageIdentity: receipt.imageIdentity, operation: operation)
    try persist(JSONEncoder().encode(value), at: root.appendingPathComponent("retirement.json"))
    return value
  }
  func retire(_ proof: VaultRetirement) throws {
    try validateRetirement(proof)
    guard try entities(image) == nil else { throw VaultError.busy }
    if FileManager.default.fileExists(atPath: image.path) {
      guard try identity(image) == proof.imageIdentity else { throw VaultError.unsafePath }
      try FileManager.default.removeItem(at: image)
    }
    // Keep the small journal/receipt tombstone for retry and orphan-key inventory.
    // It contains no plaintext vault content or unwrapped key.
  }
  private func validateRetirement(_ proof: VaultRetirement) throws {
    guard lease >= 0, let receipt, proof.version == 1, proof.vault == id,
      proof.operation.count == 16, proof.storage == root,
      proof.storageIdentity == (try identity(root)), proof.imageIdentity == receipt.imageIdentity,
      receipt.sealed, receipt.completion == proof.operation,
      try JSONDecoder().decode(
        VaultRetirement.self,
        from: Self.read(root.appendingPathComponent("retirement.json"), limit: 4096)) == proof
    else { throw VaultError.unsafePath }
    try validateContainer(receipt.container, identity: receipt.containerIdentity)
  }
  private func open(_ key: Data) async throws {
    try validateResource()
    guard volume == nil, try entities(image) == nil else { throw VaultError.busy }
    try Self.prepareMountpoint(mountpoint)
    freshSealingProof = false
    receipt?.sealed = false
    let opened = try await APFSVolume.open(image, directory: mountpoint, key: key, helper: helper)
    volume = opened
    mount = try await opened.registration(ticket: UUID())
    if relocating {
      // Publish new file identities only after the kit-derived key opened this image.
      guard let intent else { throw VaultError.invalidData }
      try persist(JSONEncoder().encode(intent), at: intentURL)
      try persistReceipt()
      relocating = false
    } else {
      try persistReceipt()
    }
    guard let mount else { throw VaultError.unavailable }
    let fd = Darwin.open(mountpoint.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { throw VaultError.unsafePath }
    defer { Darwin.close(fd) }
    var info = stat()
    var filesystem = statfs()
    guard fstat(fd, &info) == 0, fstatfs(fd, &filesystem) == 0,
      withUnsafeBytes(
        of: filesystem.f_fstypename, { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) })
        == "apfs",
      filesystem.f_flags & UInt32(MNT_LOCAL) != 0,
      info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(),
      UInt64(bitPattern: Int64(info.st_dev)) == mount.filesystem, fchmod(fd, 0o700) == 0,
      await opened.isMounted()
    else { throw VaultError.unsafePath }
    let retirement = root.appendingPathComponent("retirement.json")
    if FileManager.default.fileExists(atPath: retirement.path) {
      try FileManager.default.removeItem(at: retirement)
    }
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    var mountedURL = mountpoint
    try mountedURL.setResourceValues(values)
    let marker = openat(
      fd, ".metadata_never_index", O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard marker >= 0 else { throw VaultError.unsafePath }
    Darwin.close(marker)
  }
  private func verifyAndSeal(_ key: Data, operation: [UInt8]) async throws {
    if let volume {
      do { try await seal(operation: operation) } catch {
        guard await volume.hasExited(), try entities(image) == nil else { throw error }
        try validateResource()
        self.volume = nil
        mount = nil
        freshSealingProof = false
        receipt?.sealed = false
        try persistReceipt()
      }
    }
    try await open(key)
    try await seal(operation: operation)
  }
  private func seal(operation: [UInt8]) async throws {
    try validateResource()
    if let volume {
      try await volume.close()
    } else {
      guard freshSealingProof, receipt?.completion == operation else { throw VaultError.busy }
    }
    guard try entities(image) == nil, var committed = receipt else { throw VaultError.busy }
    committed.sealed = true
    committed.completion = operation
    try persistReceipt(committed)
    receipt = committed
    freshSealingProof = true
    self.volume = nil
    mount = nil
  }
  private func validateContainer(_ name: String, identity expected: [UInt64]) throws {
    guard name.hasPrefix("Container-"), name.count == 46,
      UUID(uuidString: String(name.dropFirst(10))) != nil
    else { throw VaultError.unsafePath }
    let folder = root.appendingPathComponent(name)
    var info = stat()
    guard folder.resolvingSymlinksInPath().path == folder.standardizedFileURL.path,
      lstat(folder.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
      info.st_uid == getuid(), info.st_mode & 0o077 == 0, try identity(folder) == expected
    else { throw VaultError.unsafePath }
  }
  private func validateResource(allowMissingImage: Bool = false) throws {
    guard let receipt else { throw VaultError.invalidData }
    try validateContainer(receipt.container, identity: receipt.containerIdentity)
    guard receipt.version == 1, receipt.vault == id, receipt.creation.count == 16,
      image.resolvingSymlinksInPath().path == image.standardizedFileURL.path
    else { throw VaultError.unsafePath }
    if allowMissingImage && !FileManager.default.fileExists(atPath: image.path) { return }
    guard try identity(image) == receipt.imageIdentity else { throw VaultError.unsafePath }
  }
  private func persistReceipt(_ candidate: Receipt? = nil) throws {
    guard let value = candidate ?? receipt else { throw VaultError.invalidData }
    try persist(JSONEncoder().encode(value), at: receiptURL)
  }
  private func persist(_ bytes: Data, at destination: URL) throws {
    let temporary = root.appendingPathComponent(".receipt-" + UUID().uuidString)
    let fd = Darwin.open(
      temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw VaultError.unsafePath }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer {
      try? handle.close()
      try? FileManager.default.removeItem(at: temporary)
    }
    try handle.write(contentsOf: bytes)
    try handle.synchronize()
    guard fcntl(fd, F_FULLFSYNC) == 0, rename(temporary.path, destination.path) == 0 else {
      throw VaultError.unavailable
    }
    let parent = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard parent >= 0 else { throw VaultError.unsafePath }
    defer { Darwin.close(parent) }
    guard fsync(parent) == 0, fsync_volume_np(parent, SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT) == 0
    else { throw VaultError.unavailable }
  }
  private static func operationID(_ record: Data) throws -> [UInt8] {
    guard record.count <= 16384,
      let value = try JSONSerialization.jsonObject(with: record) as? [String: Any],
      let array = value["operation"] as? [Int], array.count == 16,
      array.allSatisfy({ (0...255).contains($0) })
    else { throw VaultError.invalidData }
    return array.map(UInt8.init)
  }
  static func privateDirectory(_ root: URL) throws {
    guard root.isFileURL, root.resolvingSymlinksInPath().path == root.standardizedFileURL.path
    else {
      throw VaultError.unsafePath
    }
    try FileManager.default.createDirectory(
      at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var info = stat()
    guard lstat(root.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid(),
      info.st_mode & 0o077 == 0
    else { throw VaultError.unsafePath }
  }
  private static func prepareMountpoint(_ path: URL) throws {
    guard path.resolvingSymlinksInPath().path == path.standardizedFileURL.path else {
      throw VaultError.unsafePath
    }
    if !FileManager.default.fileExists(atPath: path.path) {
      try FileManager.default.createDirectory(
        at: path, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o000])
    }
    var info = stat()
    var parent = stat()
    guard lstat(path.path, &info) == 0, stat(path.deletingLastPathComponent().path, &parent) == 0,
      info.st_mode & S_IFMT == S_IFDIR, info.st_dev == parent.st_dev, info.st_uid == getuid(),
      chmod(path.path, 0o700) == 0
    else { throw VaultError.unsafePath }
    let empty: Bool
    do { empty = try FileManager.default.contentsOfDirectory(atPath: path.path).isEmpty } catch {
      guard chmod(path.path, 0o000) == 0 else { throw VaultError.unsafePath }
      throw error
    }
    guard chmod(path.path, 0o000) == 0, empty else { throw VaultError.unsafePath }
  }
  private static func read(_ url: URL, limit: Int) throws -> Data {
    let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    guard fd >= 0 else { throw VaultError.unsafePath }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? handle.close() }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      info.st_size <= limit,
      let data = try handle.read(upToCount: limit + 1), data.count <= limit
    else { throw VaultError.unsafePath }
    return data
  }
}

import CAvenCrypto

precondition(aven_crypto_abi_version() == 1)
var prepared: OpaquePointer?
var password = Array("a fixture passphrase only".utf8)
let result = password.withUnsafeBufferPointer {
    aven_crypto_prepare($0.baseAddress, $0.count, &prepared)
}
_ = password.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
precondition(result == 0)
defer { aven_crypto_prepared_free(prepared) }
var kit = AvenBuffer(data: nil, len: 0)
var id = AvenBuffer(data: nil, len: 0)
precondition(aven_crypto_prepared_export(prepared, &kit, &id) == 0)
precondition(kit.len == 90 && id.len == 16)
aven_crypto_buffer_free(&kit)
aven_crypto_buffer_free(&id)
precondition(kit.data == nil && kit.len == 0)
print("Swift import and recovery-buffer ownership passed")

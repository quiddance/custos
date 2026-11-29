use aven_crypto::{Envelope, Id, Record, RecoveryKit};
#[test]
fn bounded_random_and_nested_inputs_never_panic() {
    let mut state = 0x91ab3754u32;
    for length in (0..=Record::MAX_SIZE + 1).step_by(7) {
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes.push(state as u8);
        }
        let _ = Envelope::decode(&bytes);
        let _ = Record::decode(&bytes);
        let _ = RecoveryKit::import(&bytes, Id([0; 16]));
    }
    for depth in [10, 128, 129, 1024] {
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        assert!(Record::decode(nested.as_bytes()).is_err());
        assert!(Envelope::decode(nested.as_bytes()).is_err());
    }
}

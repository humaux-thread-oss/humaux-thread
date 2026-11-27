//! `adapters::tests::token_keys_install` — process-wide token key installation (ADR-0059 D-G).
//! Depends-on: crates=[humaux-adapters]; services=[]; env=[]; modules=[adapters::retrieve]
//! Called-by: [cargo-test]
//! Invariants: [one fresh test process, synthetic key sets, conflict leaves the original set installed]
//! Spec: ADR-0059 D-G

use humaux_adapters::retrieve::{TokenKeys, install_token_keys};

fn keys(previous: u8) -> TokenKeys {
    TokenKeys::new(vec![0x9d; 32], Some(vec![previous; 32])).expect("valid synthetic key set")
}

#[test]
fn rejects_a_conflicting_key_set_and_preserves_the_first() {
    assert!(install_token_keys(keys(0x52)).is_ok(), "first install");

    let rejected = install_token_keys(keys(0x37)).expect_err("different key set must be rejected");
    assert!(
        rejected == "a different token key set is already installed",
        "installation must return its stable conflict error"
    );
    assert!(
        install_token_keys(keys(0x52)).is_ok(),
        "the first key set must remain installed"
    );
}

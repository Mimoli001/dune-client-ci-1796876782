use dune_api::{password_strength, AccountBackend, UnconfiguredBackend};

#[test]
fn password_strength_is_deterministic() {
    assert_eq!(password_strength("short"), 0);
    assert_eq!(password_strength("Longpass1!"), 4);
}

#[tokio::test]
async fn unconfigured_backend_never_fakes_login() {
    let error = UnconfiguredBackend
        .sign_in("demo", "demo")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not configured"));
}

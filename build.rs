fn main() {
    println!("cargo::rerun-if-changed=assets/icon.ico");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("FileDescription", "diskitude-rune");
        res.set("ProductName", "diskitude-rune");
        // highestAvailable: administrators get the UAC prompt (direct NTFS $MFT access),
        // standard users start without one and fall back to the parallel walk. Release
        // builds only, so debug builds and `cargo test` never prompt.
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            res.set_manifest(
                r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="highestAvailable" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>"#,
            );
        }
        res.compile().expect("failed to embed Windows resources");
    }
}

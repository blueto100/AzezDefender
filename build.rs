use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../../assets/azez.ico");
    println!("cargo:rerun-if-changed=../../build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        let mut res = winresource::WindowsResource::new();
        res.set_manifest(
            r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.1.0.0" processorArchitecture="*" name="AzezDefender" type="win32"/>
  <description>AzezDefender - Native Windows AI Agent Sandbox</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#,
        );

        let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
        let icon_path = manifest_dir.join("../../assets/azez.ico");
        if icon_path.exists() {
            if let Some(p) = icon_path.to_str() {
                res.set_icon(p);
            }
        }

        if let Err(err) = res.compile() {
            println!("cargo:warning=Failed to compile Windows resources: {err}");
        }
    }
}

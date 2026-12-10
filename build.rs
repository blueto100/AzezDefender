use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../../assets/azez.ico");
    println!("cargo:rerun-if-changed=../../build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
        let pkg_name = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "azez".to_string());
        let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.2".to_string());
        let (orig_name, file_desc, is_dll) = match pkg_name.as_str() {
            "azez-cli" => (
                "azz.exe",
                "AzezDefender Native Windows AppContainer Sandbox CLI",
                false,
            ),
            "azez-gui" => (
                "azez-ui.exe",
                "AzezDefender Native Windows AppContainer Sandbox Dashboard",
                false,
            ),
            "azez-shellext" => (
                "azez_shellext.dll",
                "AzezDefender Windows 11 File Explorer Context Menu Extension",
                true,
            ),
            _ => (
                "azez.exe",
                "AzezDefender Native Windows AppContainer Sandbox",
                false,
            ),
        };

        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "AzezDefender");
        res.set("FileDescription", file_desc);
        res.set("CompanyName", "Azezify / blueto100");
        res.set(
            "LegalCopyright",
            "Copyright (c) 2026 Omar Kamal (blueto100). MIT OR Apache-2.0",
        );
        res.set("OriginalFilename", orig_name);
        res.set("InternalName", orig_name);
        res.set("FileVersion", &format!("{pkg_ver}.0"));
        res.set("ProductVersion", &format!("{pkg_ver}.0"));

        // Embed clean `asInvoker` manifest on executables (never triggers legacy UAC-dropper heuristics)
        if !is_dll {
            let manifest = format!(
                r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{pkg_ver}.0" processorArchitecture="*" name="Azezify.AzezDefender.{pkg_name}" type="win32"/>
  <description>{file_desc}</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 and Windows 11 -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <!-- Windows 8.1 -->
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
    </application>
  </compatibility>
</assembly>
"#
            );
            res.set_manifest(&manifest);

            let manifest_dir =
                PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
            let icon_path = manifest_dir.join("../../assets/azez.ico");
            if icon_path.exists() {
                if let Some(p) = icon_path.to_str() {
                    res.set_icon(p);
                }
            }
        }

        if let Err(err) = res.compile() {
            println!("cargo:warning=Failed to compile Windows resources: {err}");
        }
    }
}

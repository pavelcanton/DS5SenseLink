fn win32_four_part_version(pkg_ver: &str) -> String {
    let base = pkg_ver.split(['-', '+']).next().unwrap_or("1.0.0");
    let mut nums = [0u16; 4];
    for (idx, seg) in base.split('.').take(4).enumerate() {
        nums[idx] = seg.parse::<u16>().unwrap_or(0);
    }
    format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3])
}

fn main() {
    println!("cargo:rerun-if-changed=../../assets/ds5senselink.ico");
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }

    // SEC-022: Harden portable PE DLL search order at image load time (LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x0800)
    // and enable Control Flow Guard / High-Entropy ASLR / DEP on MSVC targets.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=DS5SenseLink=/DEPENDENTLOADFLAG:0x800");
        println!("cargo:rustc-link-arg-bin=DS5SenseLink=/HIGHENTROPYVA");
        println!("cargo:rustc-link-arg-bin=DS5SenseLink=/DYNAMICBASE");
        println!("cargo:rustc-link-arg-bin=DS5SenseLink=/NXCOMPAT");
        println!("cargo:rustc-link-arg-bin=DS5SenseLink=/GUARD:CF");
    }

    #[cfg(windows)]
    {
        let pkg_ver = env!("CARGO_PKG_VERSION");
        let asm_ver = win32_four_part_version(pkg_ver);
        let manifest = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{asm_ver}" processorArchitecture="*" name="DS5SenseLink" type="win32"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>"#
        );

        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/ds5senselink.ico");
        res.set("ProductName", "DS5SenseLink");
        res.set("FileDescription", "DS5SenseLink Native DualSense Studio");
        res.set("OriginalFilename", "DS5SenseLink.exe");
        res.set("InternalName", "DS5SenseLink");
        res.set("LegalCopyright", "MIT License — DS5SenseLink Contributors");
        res.set("ProductVersion", &asm_ver);
        res.set("FileVersion", &asm_ver);
        res.set_manifest(&manifest);
        if let Err(err) = res.compile() {
            eprintln!("winresource failed: {err}");
            std::process::exit(1);
        }
    }
}

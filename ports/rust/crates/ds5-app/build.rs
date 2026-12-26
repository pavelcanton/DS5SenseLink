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
    #[cfg(windows)]
    {
        let pkg_ver = env!("CARGO_PKG_VERSION");
        let asm_ver = win32_four_part_version(pkg_ver);
        let manifest = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{asm_ver}" processorArchitecture="*" name="DS5SenseLink" type="win32"/>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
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
        res.set("ProductVersion", pkg_ver);
        res.set("FileVersion", pkg_ver);
        res.set_manifest(&manifest);
        if let Err(err) = res.compile() {
            eprintln!("winresource failed: {err}");
            std::process::exit(1);
        }
    }
}

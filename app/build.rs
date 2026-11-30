fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("../ui/app.slint", config).expect("Slint build failed");

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../assets/outcrop.ico")
            .set("ProductName", "Outcrop")
            .set("FileDescription", "Outcrop PE hex and resource editor")
            .set("LegalCopyright", "Copyright (c) 2026 debrainers")
            .set("OriginalFilename", "outcrop.exe");
        if let Err(error) = res.compile() {
            println!("cargo:warning=Could not embed the Windows icon: {error}");
        }
    }
}

fn main() {
    // Debug builds (and so the tests) keep the element names that the
    // testing backend's `ElementHandle` needs to find and click elements;
    // release builds leave them out.
    let debug = std::env::var("PROFILE").as_deref() == Ok("debug");
    let config = slint_build::CompilerConfiguration::new().with_debug_info(debug);
    slint_build::compile_with_config("ui/main.slint", config).expect("compile ui/main.slint");
}

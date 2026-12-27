fn main() -> anyhow::Result<()> {
    #[cfg(feature = "fleet")]
    if std::env::args_os().nth(1).is_some_and(|a| a == "fleet") {
        return sockowl::run_fleet();
    }
    sockowl::run()
}

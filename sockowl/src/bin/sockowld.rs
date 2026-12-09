use std::process::ExitCode;

fn main() -> ExitCode {
    match sockowl::run_daemon() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sockowld: {e:#}");
            // EX_CONFIG: the unit does not restart on it.
            if e.downcast_ref::<sockowl::RulesFileError>().is_some() { ExitCode::from(78) } else { ExitCode::FAILURE }
        }
    }
}

fn main() -> std::process::ExitCode {
    if situ_elevation::worker_main().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        // Do not print plan contents, targets or launch arguments.
        eprintln!("situ: restricted elevation worker stopped");
        std::process::ExitCode::FAILURE
    }
}

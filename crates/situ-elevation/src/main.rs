fn main() -> std::process::ExitCode {
    match situ_elevation::worker_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Never display the original error: it may contain paths or request data.
            let (stage, os_error) = situ_elevation::authorization_failure(&error);
            eprintln!("situ: restricted worker stopped (stage={stage}, os_error={os_error:?})");
            std::process::ExitCode::FAILURE
        }
    }
}

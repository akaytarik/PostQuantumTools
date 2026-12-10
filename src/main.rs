use std::io::{Error, ErrorKind};

fn main() {
    // `pqtools rules | head` closes stdout before everything is printed. Exit
    // quietly, as Unix tools do, instead of a panic and a backtrace from
    // `println!`. Output that decides an exit code goes through a writer that
    // tolerates the closed pipe (see `cli::print_out`).
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let msg = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());
        if msg.is_some_and(is_closed_stdout) {
            std::process::exit(0);
        }
        default_hook(info);
    }));
    std::process::exit(pqtools::cli::main_with_args(std::env::args_os()));
}

/// The panic std's `print!` raises when stdout is a closed pipe, e.g.
/// `failed printing to stdout: Broken pipe (os error 32)`.
fn is_closed_stdout(msg: &str) -> bool {
    msg.starts_with("failed printing to stdout")
        // EPIPE on Unix; ERROR_BROKEN_PIPE and ERROR_NO_DATA on Windows.
        && [32, 109, 232]
            .into_iter()
            .map(Error::from_raw_os_error)
            .any(|e| e.kind() == ErrorKind::BrokenPipe && msg.ends_with(&e.to_string()))
}

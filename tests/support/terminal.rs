//! Runs a command with its output on a pseudo-terminal, as a person sees it.
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::{fd::OwnedFd, unix::fs::OpenOptionsExt},
    process::{Command, ExitStatus, Stdio},
};

/// The exit status, and standard output and error in the order of writing.
pub fn on_terminal(command: &mut Command) -> (ExitStatus, String) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let controller: OwnedFd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let name = ptsname(&controller, Vec::new()).unwrap();
    let terminal: File = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOCTTY.bits() as i32)
        .open(name.to_str().unwrap())
        .unwrap();
    let reader = std::thread::spawn(move || {
        let (mut controller, mut output, mut buffer) = (File::from(controller), vec![], [0; 4096]);
        // Linux reports an error, not the end of the file, when every process
        // has closed the terminal.
        while let Ok(count @ 1..) = controller.read(&mut buffer) {
            output.extend_from_slice(&buffer[..count]);
        }
        String::from_utf8(output).unwrap().replace("\r\n", "\n")
    });
    let status = command
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(terminal.try_clone().unwrap())
        .stderr(terminal.try_clone().unwrap())
        .status()
        .unwrap();
    // The command keeps its own handles until they are replaced.
    command.stdout(Stdio::null()).stderr(Stdio::null());
    drop(terminal);
    (status, reader.join().unwrap())
}

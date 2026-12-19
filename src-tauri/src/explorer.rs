//! Explorer, opened on a file the host chose.
//!
//! For OPEN FOLDER (the offline basemap) and SHOW IN FOLDER (a database backup).
//! Neither command takes an argument from the page: the path is the host's own,
//! so the page cannot use this to open anything else. Explorer is run by its
//! full path under `%SystemRoot%`, never by a bare name.

use std::path::Path;

/// Open Explorer with `file` selected, or on `dir` when `file` is not there.
pub fn reveal(file: &Path, dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let explorer = std::path::PathBuf::from(root).join("explorer.exe");
        // Select the file when there is one, so it is the thing the operator sees.
        let mut cmd = std::process::Command::new(explorer);
        if file.is_file() {
            select(&mut cmd, file);
        } else {
            cmd.arg(dir);
        }
        // Explorer's exit code means nothing (it is 1 on success), so only a
        // failure to start it is an error.
        cmd.spawn()
            .map_err(|e| format!("Explorer could not be started: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (file, dir);
        Err("Opening the folder is only supported on Windows.".to_string())
    }
}

/// Add `/select,"<file>"` to `cmd`, as written, with the quotes around the path
/// alone.
///
/// Explorer splits its command line at commas outside quotes. `Command::arg`
/// quotes a whole argument that has a space in it, `"/select,C:\Users\John
/// Smith\…"`, and Explorer read that as one field that was not `/select`: it
/// opened its default window instead of Downloads. A comma in the path did the
/// same. A Windows path cannot hold a quote, so quoting the path is enough.
#[cfg(windows)]
fn select(cmd: &mut std::process::Command, file: &Path) {
    use std::os::windows::process::CommandExt;
    let mut arg = std::ffi::OsString::from("/select,\"");
    arg.push(file.as_os_str());
    arg.push("\"");
    cmd.raw_arg(arg);
}

#[cfg(all(test, windows))]
mod tests {
    use super::select;
    use std::path::Path;

    /// What Explorer would be given, seen through `cmd /c echo`, which prints
    /// the rest of its command line as it arrived. `/u` makes it print UTF-16,
    /// so the Thai letters come back as they went in.
    fn as_received(file: &Path) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let mut cmd = std::process::Command::new(Path::new(&root).join("System32").join("cmd.exe"));
        cmd.args(["/d", "/u", "/c", "echo"]);
        select(&mut cmd, file);
        let out = cmd.output().expect("cmd.exe did not run");
        assert!(out.status.success(), "{out:?}");
        let wide: Vec<u16> = out
            .stdout
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        String::from_utf16(&wide).unwrap().trim_end().to_string()
    }

    #[test]
    fn explorer_gets_the_path_whole_and_quoted_after_select() {
        for file in [
            r"C:\Users\John Smith\Downloads\LOCKON-EWAC-backup-2026-12-18-143005.db",
            r"D:\O'Brien ณัฐ, x\Downloads\LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db",
            r"C:\Users\x\Downloads\LOCKON-EWAC-backup-2026-12-18-143005.db",
        ] {
            assert_eq!(as_received(Path::new(file)), format!("/select,\"{file}\""));
        }
    }
}

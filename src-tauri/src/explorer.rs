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
            cmd.arg(format!("/select,{}", file.display()));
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

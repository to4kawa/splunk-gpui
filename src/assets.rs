//! Embedded assets: break-screen image source and break music playback.

use rodio::Source as _;

/// Start looping the bundled break music (`assets/break.m4a`) at low volume.
/// Returns None silently when the file or an audio device is unavailable.
pub(crate) fn start_boss_audio(volume: f32) -> Option<(rodio::OutputStream, rodio::Sink)> {
    fn try_play<R: std::io::Read + std::io::Seek + Send + Sync + 'static>(
        reader: R,
        volume: f32,
    ) -> Option<(rodio::OutputStream, rodio::Sink)> {
        let source = rodio::Decoder::new(reader).ok()?;
        let (stream, handle) = rodio::OutputStream::try_default().ok()?;
        let sink = rodio::Sink::try_new(&handle).ok()?;
        sink.set_volume(volume);
        sink.append(source.repeat_infinite());
        Some((stream, sink))
    }
    // Embedded asset first (single-exe distribution), then files on disk.
    if let Some(x) = try_play(std::io::Cursor::new(include_bytes!("../assets/break.m4a") as &[u8]), volume) {
        return Some(x);
    }
    let mut candidates: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from("assets/break.m4a")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../../assets/break.m4a"));
            candidates.push(dir.join("../assets/break.m4a"));
        }
    }
    let file = candidates.iter().find_map(|p| std::fs::File::open(p).ok())?;
    try_play(std::io::BufReader::new(file), volume)
}

/// File-backed asset source rooted at the crate directory, so `img("assets/…")`
/// works regardless of the process working directory. (The default `()`
/// asset source returns nothing, leaving every `img()` blank.)
pub(crate) struct DirAssets(pub(crate) std::path::PathBuf);

impl gpui::AssetSource for DirAssets {
    fn load(&self, path: &str) -> gpui::Result<Option<std::borrow::Cow<'static, [u8]>>> {
        // Embedded assets first (single-exe distribution), then the crate dir on disk.
        if path == "assets/break.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(include_bytes!("../assets/break.png"))));
        }
        match std::fs::read(self.0.join(path)) {
            Ok(bytes) => Ok(Some(std::borrow::Cow::Owned(bytes))),
            Err(_) => Ok(None),
        }
    }

    fn list(&self, _path: &str) -> gpui::Result<Vec<gpui::SharedString>> {
        Ok(vec![])
    }
}


//! The videos of Windows games: Wine plays them with GStreamer, and many a Linux system has only the free formats of that. Games
//! mostly have the other ones, H.264 and Windows Media. Without these a game skips its first video, stays black, or ends.

use std::path::Path;

use zts_core::tools::install;

/// What plays them, by the file of each part, and its package on Arch, on Debian and Ubuntu, on Fedora and on openSUSE.
const PARTS: [(&str, [&str; 4]); 2] = [
    ("libgstlibav.so", ["gst-libav", "gstreamer1.0-libav", "gstreamer1-plugin-libav", "gstreamer-plugins-libav"]),
    // (It opens the files of Windows Media.)
    ("libgstasf.so", ["gst-plugins-ugly", "gstreamer1.0-plugins-ugly", "gstreamer1-plugins-ugly-free", "gstreamer-plugins-ugly"]),
];
const FOLDERS: [&str; 3] = ["usr/lib/gstreamer-1.0", "usr/lib64/gstreamer-1.0", "usr/lib/x86_64-linux-gnu/gstreamer-1.0"];

/// The parts of Wine that say when a video cannot be played.
pub const WINE_SAYS: &str = "err+mfplat,err+quartz";

/// How to install the parts that are not below `root`; `None`: all are there.
pub fn missing(root: &Path) -> Option<String> {
    let there = |part: &str| FOLDERS.iter().any(|folder| root.join(folder).join(part).exists());
    let packages: Vec<_> = PARTS.into_iter().filter(|(part, _)| !there(part)).map(|(_, packages)| packages).collect();
    let on = |system: usize| packages.iter().map(|names| names[system]).collect::<Vec<_>>().join(" ");
    let [arch, debian, fedora, suse] = [0, 1, 2, 3].map(on);
    (!packages.is_empty()).then(|| install([&arch, &debian, &fedora, &suse]))
}

/// Whether a video could not be played, by what Wine `said`.
pub fn could_not_play(said: &str) -> bool {
    said.contains("GStreamer installation is missing a plug-in")
}

/// What the user should know after that. `how`: see [`missing`].
pub fn told(how: &str) -> String {
    format!("some of its videos could not play, because this computer lacks a part for them. To install it: {how}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn what_plays_videos_is_looked_for_where_each_system_has_it() {
        let root = std::env::temp_dir().join(format!("zts-video-{}", zts_core::canary::random_token()));
        let both = missing(&root).unwrap();
        assert!(both.contains("libav") && both.contains("ugly"), "{both}");
        fs::create_dir_all(root.join("usr/lib64/gstreamer-1.0")).unwrap();
        fs::write(root.join("usr/lib64/gstreamer-1.0/libgstlibav.so"), "").unwrap();
        let one = missing(&root).unwrap();
        assert!(!one.contains("libav") && one.contains("ugly"), "{one}");
        fs::create_dir_all(root.join("usr/lib/x86_64-linux-gnu/gstreamer-1.0")).unwrap();
        fs::write(root.join("usr/lib/x86_64-linux-gnu/gstreamer-1.0/libgstasf.so"), "").unwrap();
        assert_eq!(missing(&root), None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wine_says_that_a_video_has_no_decoder() {
        assert!(could_not_play("x\nwinegstreamer error: decodebin1: Your GStreamer installation is missing a plug-in.\nwinegstreamer error: decodebin1: ../gst_decode_bin_expose ():\nno suitable plugins found:\nMissing decoder: H.264 (High Profile) (video/x-h264, level=(string)3)\n"));
        assert!(!could_not_play("0024:err:quartz:autoplug Failed to create filter for L\"Video Renderer\", hr 0x80004005.\nwinegstreamer error: typefind: Internal data stream error.\n"));
        assert!(!could_not_play(""));
    }
}

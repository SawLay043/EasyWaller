use eframe::egui::IconData;

const APP_ICON_PNG: &[u8] = include_bytes!("../icons/256x.png");

/// Loads the bundled 256x256 PNG app icon for the window and taskbar.
pub fn load_app_icon() -> IconData {
    eframe::icon_data::from_png_bytes(APP_ICON_PNG)
        .expect("bundled icons/256x.png must be a valid PNG")
}

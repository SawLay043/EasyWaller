#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod firewall;
mod scanner;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Easy Waller — Windows Firewall Blocker")
            .with_inner_size([860.0, 600.0])
            .with_min_inner_size([680.0, 440.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "Easy Waller",
        options,
        Box::new(|cc| Ok(Box::new(app::EasyWallerApp::new(cc)))),
    )
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod firewall;
mod icon;
mod scanner;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Easy Waller — Windows Firewall Blocker")
            .with_inner_size([860.0, 600.0])
            .with_min_inner_size([680.0, 440.0])
            .with_drag_and_drop(true)
            .with_icon(std::sync::Arc::new(icon::load_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "Easy Waller",
        options,
        Box::new(|cc| {
            // In eframe 0.29, theme preference lives on egui::Context (defaulting to System).
            // Force Dark mode for both egui visuals and the native Windows titlebar so
            // Windows Light Mode never overrides the app's dark theme.
            cc.egui_ctx.set_theme(egui::Theme::Dark);
            cc.egui_ctx
                .send_viewport_cmd(egui::ViewportCommand::SetTheme(egui::SystemTheme::Dark));
            Ok(Box::new(app::EasyWallerApp::new(cc)))
        }),
    )
}

use crate::firewall::{self, BlockDirection, ManagedProgram};
use crate::scanner;
use eframe::egui::{self, Color32, Margin, Pos2, Rect, RichText, Rounding, Stroke, Vec2};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

// ── Color Palette ────────────────────────────────────────────────────────────
const BG_BASE: Color32 = Color32::from_rgb(11, 15, 22);
const BG_HEADER: Color32 = Color32::from_rgb(16, 21, 30);
const BG_STATUS: Color32 = Color32::from_rgb(14, 18, 26);
const BG_SURFACE: Color32 = Color32::from_rgb(19, 26, 36);
const BG_SURFACE_ALT: Color32 = Color32::from_rgb(15, 21, 30);
const BG_INPUT: Color32 = Color32::from_rgb(12, 17, 25);
const BG_FAINT: Color32 = Color32::from_rgb(17, 23, 33);

const BG_CONTROL: Color32 = Color32::from_rgb(28, 37, 52);
const BG_CONTROL_HOVER: Color32 = Color32::from_rgb(39, 51, 71);
const BG_CONTROL_ACTIVE: Color32 = Color32::from_rgb(49, 64, 88);
const BG_CONTROL_OPEN: Color32 = Color32::from_rgb(34, 45, 64);
const BG_DISABLED: Color32 = Color32::from_rgb(22, 28, 39);

const BORDER_SUBTLE: Color32 = Color32::from_rgb(32, 42, 58);
const BORDER_DEFAULT: Color32 = Color32::from_rgb(48, 61, 82);
const BORDER_STRONG: Color32 = Color32::from_rgb(71, 85, 105);
const BORDER_DISABLED: Color32 = Color32::from_rgb(33, 42, 56);

const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const TEXT_DISABLED: Color32 = Color32::from_rgb(82, 97, 119);

const ACCENT_RED: Color32 = Color32::from_rgb(220, 38, 38); // #dc2626
const ACCENT_RED_STROKE: Color32 = Color32::from_rgb(239, 68, 68);
const ACCENT_RED_DARK_BG: Color32 = Color32::from_rgb(58, 22, 28);
const ACCENT_RED_DARK_STROKE: Color32 = Color32::from_rgb(115, 38, 46);
const ACCENT_RED_SOFT: Color32 = Color32::from_rgb(252, 165, 165);

const ACCENT_GREEN_BG: Color32 = Color32::from_rgb(20, 83, 45);
const ACCENT_GREEN_FG: Color32 = Color32::from_rgb(134, 239, 172);
const ACCENT_GREEN_DOT: Color32 = Color32::from_rgb(34, 197, 94);

const ACCENT_AMBER_BG: Color32 = Color32::from_rgb(120, 53, 15);
const ACCENT_AMBER_FG: Color32 = Color32::from_rgb(253, 230, 138);
const ACCENT_BLUE_DOT: Color32 = Color32::from_rgb(96, 165, 250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    All,
    Blocked,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Info,
    Success,
    Error,
}

struct StatusMessage {
    text: String,
    kind: StatusKind,
}

struct WorkerResult {
    programs: Option<Vec<ManagedProgram>>,
    status: StatusMessage,
}

struct FolderScanModal {
    folder: PathBuf,
    recursive: bool,
    entries: Vec<(PathBuf, bool)>,
    filter: String,
}

pub struct EasyWallerApp {
    is_elevated: bool,
    programs: Vec<ManagedProgram>,
    direction: BlockDirection,
    search: String,
    filter: FilterMode,
    easy_waller_only: bool,
    busy: bool,
    busy_label: String,
    status: StatusMessage,
    tx: Sender<WorkerResult>,
    rx: Receiver<WorkerResult>,
    folder_modal: Option<FolderScanModal>,
    confirm_remove_all: bool,
}

impl EasyWallerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_theme(&cc.egui_ctx);

        let is_elevated = firewall::is_elevated();
        let (tx, rx) = mpsc::channel();

        let mut app = Self {
            is_elevated,
            programs: Vec::new(),
            direction: BlockDirection::Both,
            search: String::new(),
            filter: FilterMode::All,
            easy_waller_only: false,
            busy: false,
            busy_label: String::new(),
            status: StatusMessage {
                text: "Loading Windows Firewall rules...".to_string(),
                kind: StatusKind::Info,
            },
            tx,
            rx,
            folder_modal: None,
            confirm_remove_all: false,
        };

        app.spawn_refresh(&cc.egui_ctx);
        app
    }

    fn spawn_refresh(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.busy_label = "Syncing with Windows Firewall...".to_string();
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let res = match firewall::list_rules() {
                Ok(programs) => {
                    let count = programs.len();
                    WorkerResult {
                        programs: Some(programs),
                        status: StatusMessage {
                            text: format!(
                                "Synced {count} blocked program{} from Windows Firewall.",
                                if count == 1 { "" } else { "s" }
                            ),
                            kind: StatusKind::Info,
                        },
                    }
                }
                Err(e) => WorkerResult {
                    programs: None,
                    status: StatusMessage {
                        text: e,
                        kind: StatusKind::Error,
                    },
                },
            };
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn spawn_block_paths(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        if paths.is_empty() || self.busy {
            return;
        }
        if !self.is_elevated {
            self.status = StatusMessage {
                text: "Administrator privileges are required to modify Windows Firewall. Click 'Relaunch as Admin' above.".to_string(),
                kind: StatusKind::Error,
            };
            return;
        }

        let count = paths.len();
        let dir = self.direction;
        self.busy = true;
        self.busy_label = format!(
            "Blocking {count} program{} ({})...",
            if count == 1 { "" } else { "s" },
            dir.label()
        );
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let (ok_count, errors) = firewall::block_programs_batch(&paths, dir);
            let programs = firewall::list_rules().ok();

            let status = if errors.is_empty() {
                StatusMessage {
                    text: format!(
                        "Blocked {ok_count} program{} ({}).",
                        if ok_count == 1 { "" } else { "s" },
                        dir.label()
                    ),
                    kind: StatusKind::Success,
                }
            } else {
                StatusMessage {
                    text: format!(
                        "Blocked {ok_count}/{count}. Errors: {}",
                        errors.join(" | ")
                    ),
                    kind: StatusKind::Error,
                }
            };

            let _ = tx.send(WorkerResult { programs, status });
            ctx.request_repaint();
        });
    }

    fn spawn_toggle_program(&mut self, ctx: &egui::Context, program: ManagedProgram, enable: bool) {
        if self.busy {
            return;
        }
        if !self.is_elevated {
            self.status = StatusMessage {
                text: "Administrator privileges required. Click 'Relaunch as Admin' above."
                    .to_string(),
                kind: StatusKind::Error,
            };
            return;
        }

        let name = program.display_name.clone();
        self.busy = true;
        self.busy_label = format!(
            "{} {name}...",
            if enable { "Blocking" } else { "Pausing block for" }
        );
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let result = firewall::set_program_enabled(&program, enable);
            let programs = firewall::list_rules().ok();
            let status = match result {
                Ok(()) => StatusMessage {
                    text: if enable {
                        format!("Blocked {name} (rules enabled).")
                    } else {
                        format!("Paused block for {name} (rules disabled).")
                    },
                    kind: StatusKind::Success,
                },
                Err(e) => StatusMessage {
                    text: format!("Failed to update {name}: {e}"),
                    kind: StatusKind::Error,
                },
            };
            let _ = tx.send(WorkerResult { programs, status });
            ctx.request_repaint();
        });
    }

    fn spawn_remove_program(&mut self, ctx: &egui::Context, program: ManagedProgram) {
        if self.busy {
            return;
        }
        if !self.is_elevated {
            self.status = StatusMessage {
                text: "Administrator privileges required. Click 'Relaunch as Admin' above."
                    .to_string(),
                kind: StatusKind::Error,
            };
            return;
        }

        let name = program.display_name.clone();
        self.busy = true;
        self.busy_label = format!("Removing firewall rules for {name}...");
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let result = firewall::remove_program(&program);
            let programs = firewall::list_rules().ok();
            let status = match result {
                Ok(()) => StatusMessage {
                    text: format!("Removed firewall block rules for {name}."),
                    kind: StatusKind::Success,
                },
                Err(e) => StatusMessage {
                    text: format!("Failed to remove {name}: {e}"),
                    kind: StatusKind::Error,
                },
            };
            let _ = tx.send(WorkerResult { programs, status });
            ctx.request_repaint();
        });
    }

    fn scoped_programs(&self) -> Vec<ManagedProgram> {
        if self.easy_waller_only {
            self.programs
                .iter()
                .filter(|p| p.is_easy_waller)
                .cloned()
                .collect()
        } else {
            self.programs.clone()
        }
    }

    fn spawn_bulk_toggle(&mut self, ctx: &egui::Context, enable: bool) {
        let list = self.scoped_programs();
        if self.busy || list.is_empty() {
            return;
        }
        if !self.is_elevated {
            self.status = StatusMessage {
                text: "Administrator privileges required. Click 'Relaunch as Admin' above."
                    .to_string(),
                kind: StatusKind::Error,
            };
            return;
        }

        self.busy = true;
        self.busy_label = if enable {
            "Enabling firewall block rules...".to_string()
        } else {
            "Pausing firewall block rules...".to_string()
        };
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let mut errors = Vec::new();
            let mut ok_count = 0usize;
            for prog in &list {
                match firewall::set_program_enabled(prog, enable) {
                    Ok(()) => ok_count += 1,
                    Err(e) => errors.push(format!("{}: {e}", prog.display_name)),
                }
            }
            let programs = firewall::list_rules().ok();
            let status = if errors.is_empty() {
                StatusMessage {
                    text: format!(
                        "{} rules for {ok_count} program{}.",
                        if enable { "Enabled" } else { "Paused" },
                        if ok_count == 1 { "" } else { "s" }
                    ),
                    kind: StatusKind::Success,
                }
            } else {
                StatusMessage {
                    text: format!("Updated {ok_count}, errors: {}", errors.join(" | ")),
                    kind: StatusKind::Error,
                }
            };
            let _ = tx.send(WorkerResult { programs, status });
            ctx.request_repaint();
        });
    }

    fn spawn_remove_all(&mut self, ctx: &egui::Context) {
        let list = self.scoped_programs();
        if self.busy || list.is_empty() {
            return;
        }
        if !self.is_elevated {
            self.status = StatusMessage {
                text: "Administrator privileges required. Click 'Relaunch as Admin' above."
                    .to_string(),
                kind: StatusKind::Error,
            };
            return;
        }

        self.busy = true;
        self.busy_label = "Removing firewall block rules...".to_string();
        let tx = self.tx.clone();
        let ctx = ctx.clone();

        thread::spawn(move || {
            let mut errors = Vec::new();
            let mut ok_count = 0usize;
            for prog in &list {
                match firewall::remove_program(prog) {
                    Ok(()) => ok_count += 1,
                    Err(e) => errors.push(format!("{}: {e}", prog.display_name)),
                }
            }
            let programs = firewall::list_rules().ok();
            let status = if errors.is_empty() {
                StatusMessage {
                    text: format!(
                        "Removed firewall rules for {ok_count} program{}.",
                        if ok_count == 1 { "" } else { "s" }
                    ),
                    kind: StatusKind::Success,
                }
            } else {
                StatusMessage {
                    text: format!("Removed {ok_count}, errors: {}", errors.join(" | ")),
                    kind: StatusKind::Error,
                }
            };
            let _ = tx.send(WorkerResult { programs, status });
            ctx.request_repaint();
        });
    }

    fn open_folder_scan(&mut self, folder: PathBuf) {
        let recursive = true;
        let found = scanner::scan_folder_for_exes(&folder, recursive);
        if found.is_empty() {
            self.status = StatusMessage {
                text: format!("No .exe files found in {}", folder.display()),
                kind: StatusKind::Info,
            };
            return;
        }
        let entries = found.into_iter().map(|p| (p, true)).collect();
        self.folder_modal = Some(FolderScanModal {
            folder,
            recursive,
            entries,
            filter: String::new(),
        });
    }

    fn pick_exe_files(&mut self, ctx: &egui::Context) {
        if let Some(files) = rfd::FileDialog::new()
            .set_title("Select executable(s) to block")
            .add_filter("Programs (*.exe)", &["exe"])
            .pick_files()
        {
            self.spawn_block_paths(ctx, files);
        }
    }

    fn pick_folder_to_scan(&mut self) {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title("Select a program folder to scan")
            .pick_folder()
        {
            self.open_folder_scan(folder);
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });

        if dropped.is_empty() {
            return;
        }

        let mut exe_files = Vec::new();
        let mut folders = Vec::new();

        for path in dropped {
            if path.is_dir() {
                folders.push(path);
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                exe_files.push(path);
            }
        }

        if !exe_files.is_empty() {
            self.spawn_block_paths(ctx, exe_files);
        } else if let Some(first_folder) = folders.into_iter().next() {
            self.open_folder_scan(first_folder);
        } else {
            self.status = StatusMessage {
                text: "Please drop .exe files or a folder containing executables.".to_string(),
                kind: StatusKind::Info,
            };
        }
    }

    fn poll_worker(&mut self) {
        while let Ok(res) = self.rx.try_recv() {
            if let Some(programs) = res.programs {
                self.programs = programs;
            }
            self.status = res.status;
            self.busy = false;
            self.busy_label.clear();
        }
    }
}

impl eframe::App for EasyWallerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.handle_dropped_files(ctx);

        // Top Header & Action Bar
        egui::TopBottomPanel::top("header_panel")
            .frame(
                egui::Frame::none()
                    .fill(BG_HEADER)
                    .inner_margin(Margin::symmetric(20.0, 14.0))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                // Row 1: Title, Elevation badge, Refresh button
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Easy Waller")
                                    .size(20.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            if self.is_elevated {
                                pill_badge(ui, "ADMIN", ACCENT_GREEN_BG, ACCENT_GREEN_FG);
                            } else {
                                pill_badge(ui, "NOT ELEVATED", ACCENT_AMBER_BG, ACCENT_AMBER_FG);
                            }
                        });
                        ui.add_space(1.0);
                        ui.label(
                            RichText::new(
                                "Block programs on Inbound + Outbound Windows Firewall in one click",
                            )
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Refresh", !self.busy, Vec2::new(82.0, 30.0))
                            .clicked()
                        {
                            self.spawn_refresh(ctx);
                        }
                    });
                });

                // Elevation warning banner if not running as Admin
                if !self.is_elevated {
                    ui.add_space(10.0);
                    egui::Frame::none()
                        .fill(Color32::from_rgb(69, 39, 12))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(180, 83, 9)))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(
                                        "Administrator privileges are required to add, toggle, or remove Windows Firewall rules.",
                                    )
                                    .size(12.5)
                                    .color(Color32::from_rgb(254, 243, 199)),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let btn = egui::Button::new(
                                            RichText::new("Relaunch as Admin")
                                                .strong()
                                                .color(Color32::WHITE),
                                        )
                                        .fill(Color32::from_rgb(217, 119, 6))
                                        .stroke(Stroke::new(1.0, Color32::from_rgb(245, 158, 11)))
                                        .rounding(Rounding::same(6.0));
                                        if ui.add(btn).clicked() {
                                            match firewall::relaunch_as_admin() {
                                                Ok(()) => {
                                                    ctx.send_viewport_cmd(
                                                        egui::ViewportCommand::Close,
                                                    );
                                                }
                                                Err(e) => {
                                                    self.status = StatusMessage {
                                                        text: e,
                                                        kind: StatusKind::Error,
                                                    };
                                                }
                                            }
                                        }
                                    },
                                );
                            });
                        });
                }

                ui.add_space(12.0);

                // Row 2: Primary CTAs on the left, Rule Mode selector on the right
                // (No overlapping tip text under the ComboBox dropdown!)
                ui.horizontal(|ui| {
                    if primary_button(
                        ui,
                        "+ Block .exe File(s)",
                        !self.busy,
                        Vec2::new(152.0, 34.0),
                    )
                    .clicked()
                    {
                        self.pick_exe_files(ctx);
                    }

                    ui.add_space(8.0);

                    if secondary_button(
                        ui,
                        "Scan Folder for .exe",
                        !self.busy,
                        Vec2::new(154.0, 34.0),
                    )
                    .clicked()
                    {
                        self.pick_folder_to_scan();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("direction_select")
                            .selected_text(
                                RichText::new(self.direction.label())
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            )
                            .width(142.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.direction,
                                    BlockDirection::Both,
                                    BlockDirection::Both.label(),
                                );
                                ui.selectable_value(
                                    &mut self.direction,
                                    BlockDirection::OutboundOnly,
                                    BlockDirection::OutboundOnly.label(),
                                );
                                ui.selectable_value(
                                    &mut self.direction,
                                    BlockDirection::InboundOnly,
                                    BlockDirection::InboundOnly.label(),
                                );
                            });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Rule Mode")
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                });
            });

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::none()
                    .fill(BG_STATUS)
                    .inner_margin(Margin::symmetric(20.0, 8.0))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.busy {
                        ui.add(egui::Spinner::new().size(13.0).color(ACCENT_BLUE_DOT));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(&self.busy_label)
                                .size(12.0)
                                .color(Color32::from_rgb(147, 197, 253)),
                        );
                    } else {
                        let (dot_color, text_color) = match self.status.kind {
                            StatusKind::Info => (TEXT_MUTED, TEXT_SECONDARY),
                            StatusKind::Success => (ACCENT_GREEN_DOT, ACCENT_GREEN_FG),
                            StatusKind::Error => (ACCENT_RED_STROKE, ACCENT_RED_SOFT),
                        };
                        status_dot(ui, dot_color);
                        ui.add_space(6.0);
                        ui.label(RichText::new(&self.status.text).size(12.0).color(text_color));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let total = self.programs.len();
                        let active = self.programs.iter().filter(|p| p.is_any_enabled()).count();
                        ui.label(
                            RichText::new(format!("{active} active / {total} managed"))
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        // Main Central Panel: Toolbar + Managed Programs List or Empty State
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_BASE)
                    .inner_margin(Margin::symmetric(20.0, 14.0)),
            )
            .show(ctx, |ui| {
                let scoped = self.scoped_programs();
                let total_count = scoped.len();
                let blocked_count = scoped.iter().filter(|p| p.is_any_enabled()).count();
                let paused_count = total_count.saturating_sub(blocked_count);

                // Responsive toolbar: single row on wide windows, cleanly wraps into 2 rows on smaller windows
                let avail_w = ui.available_width();
                let can_bulk = !self.busy && !scoped.is_empty();
                let mut trigger_remove_all = false;
                let mut trigger_bulk_toggle: Option<bool> = None;

                if avail_w >= 880.0 {
                    let search_w = (avail_w - 640.0).clamp(180.0, 280.0);
                    ui.horizontal(|ui| {
                        search_input(
                            ui,
                            &mut self.search,
                            "Search programs or paths...",
                            search_w,
                        );

                        ui.add_space(8.0);

                        segmented_filter_bar(
                            ui,
                            &mut self.filter,
                            total_count,
                            blocked_count,
                            paused_count,
                        );

                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut self.easy_waller_only,
                            RichText::new("Easy Waller only")
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        )
                        .on_hover_text("Show only rules created by Easy Waller");

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if danger_button(ui, "Remove All", can_bulk, Vec2::new(82.0, 28.0))
                                .clicked()
                            {
                                trigger_remove_all = true;
                            }
                            if secondary_button(ui, "Pause All", can_bulk, Vec2::new(72.0, 28.0))
                                .clicked()
                            {
                                trigger_bulk_toggle = Some(false);
                            }
                            if secondary_button(ui, "Block All", can_bulk, Vec2::new(70.0, 28.0))
                                .clicked()
                            {
                                trigger_bulk_toggle = Some(true);
                            }
                        });
                    });
                } else {
                    // Row 1: Flexible search bar + Bulk action buttons (with comfortable gap)
                    let search_w = (avail_w - 276.0).max(160.0);
                    ui.horizontal(|ui| {
                        search_input(
                            ui,
                            &mut self.search,
                            "Search programs or paths...",
                            search_w,
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if danger_button(ui, "Remove All", can_bulk, Vec2::new(82.0, 28.0))
                                .clicked()
                            {
                                trigger_remove_all = true;
                            }
                            if secondary_button(ui, "Pause All", can_bulk, Vec2::new(72.0, 28.0))
                                .clicked()
                            {
                                trigger_bulk_toggle = Some(false);
                            }
                            if secondary_button(ui, "Block All", can_bulk, Vec2::new(70.0, 28.0))
                                .clicked()
                            {
                                trigger_bulk_toggle = Some(true);
                            }
                        });
                    });

                    ui.add_space(8.0);

                    // Row 2: Segmented filter pills + Easy Waller scope toggle
                    ui.horizontal(|ui| {
                        segmented_filter_bar(
                            ui,
                            &mut self.filter,
                            total_count,
                            blocked_count,
                            paused_count,
                        );

                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut self.easy_waller_only,
                            RichText::new("Easy Waller only")
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        )
                        .on_hover_text("Show only rules created by Easy Waller");
                    });
                }

                if trigger_remove_all {
                    self.confirm_remove_all = true;
                }
                if let Some(enable) = trigger_bulk_toggle {
                    self.spawn_bulk_toggle(ctx, enable);
                }

                ui.add_space(14.0);

                // Filtered list
                let query = self.search.trim().to_ascii_lowercase();
                let filtered: Vec<ManagedProgram> = scoped
                    .iter()
                    .filter(|p| {
                        let matches_text = query.is_empty()
                            || p.display_name.to_ascii_lowercase().contains(&query)
                            || p.program_path.to_ascii_lowercase().contains(&query);
                        let matches_filter = match self.filter {
                            FilterMode::All => true,
                            FilterMode::Blocked => p.is_any_enabled(),
                            FilterMode::Paused => !p.is_any_enabled(),
                        };
                        matches_text && matches_filter
                    })
                    .cloned()
                    .collect();

                if filtered.is_empty() {
                    if self.programs.is_empty() {
                        let mut trigger_pick_exe = false;
                        let mut trigger_pick_folder = false;
                        render_empty_drop_zone(
                            ui,
                            !self.busy,
                            &mut trigger_pick_exe,
                            &mut trigger_pick_folder,
                        );
                        if trigger_pick_exe {
                            self.pick_exe_files(ctx);
                        }
                        if trigger_pick_folder {
                            self.pick_folder_to_scan();
                        }
                    } else {
                        let mut clear_filters = false;
                        render_no_matches_state(ui, &mut clear_filters);
                        if clear_filters {
                            self.search.clear();
                            self.filter = FilterMode::All;
                            self.easy_waller_only = false;
                        }
                    }
                } else {
                    let mut action_toggle: Option<(ManagedProgram, bool)> = None;
                    let mut action_remove: Option<ManagedProgram> = None;
                    let mut action_complete_both: Option<PathBuf> = None;

                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for prog in &filtered {
                                let any_enabled = prog.is_any_enabled();
                                let card_resp = egui::Frame::none()
                                    .fill(BG_SURFACE)
                                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                                    .rounding(Rounding::same(8.0))
                                    .inner_margin(Margin {
                                        left: 16.0,
                                        right: 14.0,
                                        top: 11.0,
                                        bottom: 11.0,
                                    })
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            // Right-aligned action buttons reserved first, or split layout
                                            // Compute right-side controls cleanly so left path truncates instead of pushing buttons off-screen
                                            let has_partial = !prog.is_fully_blocked()
                                                && (!prog.has_inbound() || !prog.has_outbound());
                                            let buttons_width =
                                                if has_partial { 290.0 } else { 222.0 };
                                            let left_width =
                                                (ui.available_width() - buttons_width).max(160.0);

                                            ui.allocate_ui_with_layout(
                                                Vec2::new(left_width, 38.0),
                                                egui::Layout::top_down(egui::Align::LEFT),
                                                |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            RichText::new(&prog.display_name)
                                                                .size(14.0)
                                                                .strong()
                                                                .color(TEXT_PRIMARY),
                                                        );
                                                        ui.add_space(6.0);
                                                        direction_badge(ui, "IN", &prog.inbound);
                                                        direction_badge(ui, "OUT", &prog.outbound);
                                                        if !prog.is_easy_waller {
                                                            pill_badge(
                                                                ui,
                                                                "EXISTING",
                                                                Color32::from_rgb(30, 41, 59),
                                                                TEXT_SECONDARY,
                                                            );
                                                        }
                                                    });
                                                    ui.add_space(2.0);
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&prog.program_path)
                                                                .size(11.5)
                                                                .color(TEXT_MUTED),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&prog.program_path);
                                                },
                                            );

                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if danger_button(
                                                        ui,
                                                        "Remove",
                                                        !self.busy,
                                                        Vec2::new(66.0, 28.0),
                                                    )
                                                    .clicked()
                                                    {
                                                        action_remove = Some(prog.clone());
                                                    }

                                                    let toggle_clicked = if any_enabled {
                                                        secondary_button(
                                                            ui,
                                                            "Pause",
                                                            !self.busy,
                                                            Vec2::new(62.0, 28.0),
                                                        )
                                                        .clicked()
                                                    } else {
                                                        primary_button(
                                                            ui,
                                                            "Block",
                                                            !self.busy,
                                                            Vec2::new(62.0, 28.0),
                                                        )
                                                        .clicked()
                                                    };

                                                    if toggle_clicked {
                                                        action_toggle =
                                                            Some((prog.clone(), !any_enabled));
                                                    }

                                                    if has_partial {
                                                        if amber_button(
                                                            ui,
                                                            "+ Both",
                                                            !self.busy,
                                                            Vec2::new(60.0, 28.0),
                                                        )
                                                        .on_hover_text(
                                                            "Add missing Inbound/Outbound rule so both are blocked",
                                                        )
                                                        .clicked()
                                                        {
                                                            action_complete_both =
                                                                Some(PathBuf::from(
                                                                    &prog.program_path,
                                                                ));
                                                        }
                                                    }

                                                    if subtle_button(
                                                        ui,
                                                        "Folder",
                                                        true,
                                                        Vec2::new(56.0, 28.0),
                                                    )
                                                    .on_hover_text("Show file in Explorer")
                                                    .clicked()
                                                    {
                                                        firewall::reveal_in_explorer(
                                                            &prog.program_path,
                                                        );
                                                    }
                                                },
                                            );
                                        });
                                    });

                                // Subtle left status accent strip on each card
                                let rect = card_resp.response.rect;
                                let strip_color = if any_enabled {
                                    ACCENT_RED
                                } else {
                                    BORDER_STRONG
                                };
                                let strip_rect = Rect::from_min_max(
                                    Pos2::new(rect.left() + 1.0, rect.top() + 6.0),
                                    Pos2::new(rect.left() + 4.0, rect.bottom() - 6.0),
                                );
                                ui.painter()
                                    .rect_filled(strip_rect, Rounding::same(2.0), strip_color);

                                ui.add_space(7.0);
                            }
                        });

                    if let Some((prog, enable)) = action_toggle {
                        self.spawn_toggle_program(ctx, prog, enable);
                    }
                    if let Some(prog) = action_remove {
                        self.spawn_remove_program(ctx, prog);
                    }
                    if let Some(path) = action_complete_both {
                        let prev_dir = self.direction;
                        self.direction = BlockDirection::Both;
                        self.spawn_block_paths(ctx, vec![path]);
                        self.direction = prev_dir;
                    }
                }
            });

        // Folder Scan Modal
        let mut modal_block_paths: Option<Vec<PathBuf>> = None;
        let mut close_modal = false;

        if let Some(modal) = &mut self.folder_modal {
            egui::Window::new("Scan Folder — Select Executables to Block")
                .collapsible(false)
                .resizable(true)
                .default_size(Vec2::new(620.0, 440.0))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(BG_SURFACE)
                        .stroke(Stroke::new(1.0, BORDER_DEFAULT))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(Margin::same(16.0)),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(modal.folder.display().to_string())
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        let prev_recursive = modal.recursive;
                        ui.checkbox(&mut modal.recursive, "Include subfolders");
                        if modal.recursive != prev_recursive {
                            let found =
                                scanner::scan_folder_for_exes(&modal.folder, modal.recursive);
                            modal.entries = found.into_iter().map(|p| (p, true)).collect();
                        }

                        ui.add_space(8.0);
                        search_input(ui, &mut modal.filter, "Filter .exe...", 180.0);

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if subtle_button(ui, "Select None", true, Vec2::new(82.0, 26.0))
                                .clicked()
                            {
                                for (_, checked) in &mut modal.entries {
                                    *checked = false;
                                }
                            }
                            if subtle_button(ui, "Select All", true, Vec2::new(72.0, 26.0))
                                .clicked()
                            {
                                for (_, checked) in &mut modal.entries {
                                    *checked = true;
                                }
                            }
                        });
                    });

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);

                    let filter_lc = modal.filter.trim().to_ascii_lowercase();
                    egui::ScrollArea::vertical()
                        .max_height(280.0)
                        .show(ui, |ui| {
                            for (path, checked) in &mut modal.entries {
                                let rel = path
                                    .strip_prefix(&modal.folder)
                                    .unwrap_or(path)
                                    .display()
                                    .to_string();
                                if !filter_lc.is_empty()
                                    && !rel.to_ascii_lowercase().contains(&filter_lc)
                                {
                                    continue;
                                }
                                ui.checkbox(checked, rel);
                            }
                        });

                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let selected_count = modal.entries.iter().filter(|(_, c)| *c).count();

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{selected_count} of {} selected ({})",
                                modal.entries.len(),
                                self.direction.label()
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if primary_button(
                                ui,
                                &format!("Block Selected ({selected_count})"),
                                selected_count > 0,
                                Vec2::new(140.0, 30.0),
                            )
                            .clicked()
                            {
                                let paths: Vec<PathBuf> = modal
                                    .entries
                                    .iter()
                                    .filter(|(_, c)| *c)
                                    .map(|(p, _)| p.clone())
                                    .collect();
                                modal_block_paths = Some(paths);
                                close_modal = true;
                            }

                            if secondary_button(ui, "Cancel", true, Vec2::new(72.0, 30.0)).clicked()
                            {
                                close_modal = true;
                            }
                        });
                    });
                });
        }

        if close_modal {
            self.folder_modal = None;
        }
        if let Some(paths) = modal_block_paths {
            self.spawn_block_paths(ctx, paths);
        }

        // Confirm Remove All Modal
        if self.confirm_remove_all {
            let scoped_count = self.scoped_programs().len();
            let scope_desc = if self.easy_waller_only {
                "Easy Waller"
            } else {
                "Windows Firewall block"
            };
            egui::Window::new("Remove All Block Rules?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(BG_SURFACE)
                        .stroke(Stroke::new(1.0, BORDER_DEFAULT))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(Margin::same(16.0)),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "This will delete all {scope_desc} rules for {scoped_count} program(s).\nBuilt-in Windows system rules will not be touched.",
                        ))
                        .size(13.0)
                        .color(TEXT_PRIMARY),
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Yes, Remove All", true, Vec2::new(130.0, 30.0))
                            .clicked()
                        {
                            self.confirm_remove_all = false;
                            self.spawn_remove_all(ctx);
                        }
                        if secondary_button(ui, "Cancel", true, Vec2::new(76.0, 30.0)).clicked() {
                            self.confirm_remove_all = false;
                        }
                    });
                });
        }

        // Drag-and-drop visual overlay
        let hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering_files {
            let screen_rect = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen_rect,
                0.0,
                Color32::from_rgba_unmultiplied(11, 15, 22, 220),
            );
            draw_dashed_rounded_rect(
                &painter,
                screen_rect.shrink(18.0),
                14.0,
                Stroke::new(2.5, ACCENT_RED_STROKE),
                12.0,
                8.0,
            );
            let center = screen_rect.center();
            draw_shield_icon(&painter, Pos2::new(center.x, center.y - 34.0), 26.0, true);
            painter.text(
                Pos2::new(center.x, center.y + 18.0),
                egui::Align2::CENTER_CENTER,
                format!("Drop .exe files or folders to block ({})", self.direction.label()),
                egui::FontId::proportional(18.0),
                TEXT_PRIMARY,
            );
        }
    }
}

// ── Reusable Dark-Mode UI Components ─────────────────────────────────────────

fn primary_button(ui: &mut egui::Ui, label: &str, enabled: bool, min_size: Vec2) -> egui::Response {
    if enabled {
        let btn = egui::Button::new(
            RichText::new(label)
                .size(13.0)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(ACCENT_RED)
        .stroke(Stroke::new(1.0, ACCENT_RED_STROKE))
        .rounding(Rounding::same(6.0))
        .min_size(min_size);
        ui.add(btn)
    } else {
        disabled_button(ui, label, min_size)
    }
}

fn secondary_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
    min_size: Vec2,
) -> egui::Response {
    if enabled {
        let btn = egui::Button::new(
            RichText::new(label)
                .size(12.5)
                .color(Color32::from_rgb(226, 232, 240)),
        )
        .fill(BG_CONTROL)
        .stroke(Stroke::new(1.0, BORDER_DEFAULT))
        .rounding(Rounding::same(6.0))
        .min_size(min_size);
        ui.add(btn)
    } else {
        disabled_button(ui, label, min_size)
    }
}

fn danger_button(ui: &mut egui::Ui, label: &str, enabled: bool, min_size: Vec2) -> egui::Response {
    if enabled {
        let btn = egui::Button::new(
            RichText::new(label)
                .size(12.5)
                .color(ACCENT_RED_SOFT),
        )
        .fill(ACCENT_RED_DARK_BG)
        .stroke(Stroke::new(1.0, ACCENT_RED_DARK_STROKE))
        .rounding(Rounding::same(6.0))
        .min_size(min_size);
        ui.add(btn)
    } else {
        disabled_button(ui, label, min_size)
    }
}

fn amber_button(ui: &mut egui::Ui, label: &str, enabled: bool, min_size: Vec2) -> egui::Response {
    if enabled {
        let btn = egui::Button::new(
            RichText::new(label)
                .size(12.0)
                .color(Color32::from_rgb(253, 224, 71)),
        )
        .fill(Color32::from_rgb(56, 48, 22))
        .stroke(Stroke::new(1.0, Color32::from_rgb(113, 89, 28)))
        .rounding(Rounding::same(6.0))
        .min_size(min_size);
        ui.add(btn)
    } else {
        disabled_button(ui, label, min_size)
    }
}

fn subtle_button(ui: &mut egui::Ui, label: &str, enabled: bool, min_size: Vec2) -> egui::Response {
    if enabled {
        let btn = egui::Button::new(RichText::new(label).size(12.0).color(TEXT_SECONDARY))
            .fill(BG_SURFACE_ALT)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .rounding(Rounding::same(6.0))
            .min_size(min_size);
        ui.add(btn)
    } else {
        disabled_button(ui, label, min_size)
    }
}

fn disabled_button(ui: &mut egui::Ui, label: &str, min_size: Vec2) -> egui::Response {
    // Render with explicit dark-slate disabled palette without washed-out alpha tinting
    ui.scope(|ui| {
        ui.visuals_mut().widgets.noninteractive.bg_fill = BG_DISABLED;
        ui.visuals_mut().widgets.noninteractive.weak_bg_fill = BG_DISABLED;
        ui.visuals_mut().widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_DISABLED);
        let btn = egui::Button::new(RichText::new(label).size(12.5).color(TEXT_DISABLED))
            .fill(BG_DISABLED)
            .stroke(Stroke::new(1.0, BORDER_DISABLED))
            .rounding(Rounding::same(6.0))
            .min_size(min_size);
        ui.add_enabled(false, btn)
    })
    .inner
}

fn search_input(ui: &mut egui::Ui, query: &mut String, hint: &str, width: f32) {
    let frame_resp = egui::Frame::none()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0, BORDER_DEFAULT))
        .rounding(Rounding::same(7.0))
        .inner_margin(Margin::symmetric(9.0, 4.0))
        .show(ui, |ui| {
            ui.set_min_height(22.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                // Subtle magnifying glass icon
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(13.0), egui::Sense::hover());
                let p = ui.painter();
                let center = Pos2::new(icon_rect.left() + 5.5, icon_rect.top() + 5.5);
                p.circle_stroke(center, 4.2, Stroke::new(1.3, TEXT_MUTED));
                p.line_segment(
                    [
                        Pos2::new(center.x + 3.0, center.y + 3.0),
                        Pos2::new(icon_rect.right() - 1.0, icon_rect.bottom() - 1.0),
                    ],
                    Stroke::new(1.4, TEXT_MUTED),
                );

                let text_width = if query.is_empty() {
                    (width - 44.0).max(80.0)
                } else {
                    (width - 68.0).max(80.0)
                };

                ui.add(
                    egui::TextEdit::singleline(query)
                        .frame(false)
                        .hint_text(RichText::new(hint).color(TEXT_MUTED))
                        .text_color(TEXT_PRIMARY)
                        .desired_width(text_width),
                );

                if !query.is_empty() {
                    let clear_btn = egui::Button::new(
                        RichText::new("×").size(14.0).strong().color(TEXT_SECONDARY),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::NONE)
                    .min_size(Vec2::splat(18.0));
                    if ui.add(clear_btn).on_hover_text("Clear search").clicked() {
                        query.clear();
                    }
                }
            });
        });
    let _ = frame_resp;
}

fn segmented_filter_bar(
    ui: &mut egui::Ui,
    current: &mut FilterMode,
    total: usize,
    blocked: usize,
    paused: usize,
) {
    egui::Frame::none()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                filter_pill(ui, current, FilterMode::All, &format!("All ({total})"));
                filter_pill(
                    ui,
                    current,
                    FilterMode::Blocked,
                    &format!("Blocked ({blocked})"),
                );
                filter_pill(
                    ui,
                    current,
                    FilterMode::Paused,
                    &format!("Paused ({paused})"),
                );
            });
        });
}

fn filter_pill(ui: &mut egui::Ui, current: &mut FilterMode, value: FilterMode, label: &str) {
    let selected = *current == value;
    let (fill, stroke, text_color) = if selected {
        (
            BG_CONTROL_HOVER,
            Stroke::new(1.0, BORDER_STRONG),
            TEXT_PRIMARY,
        )
    } else {
        (Color32::TRANSPARENT, Stroke::NONE, TEXT_SECONDARY)
    };

    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.0)
            .strong()
            .color(text_color),
    )
    .fill(fill)
    .stroke(stroke)
    .rounding(Rounding::same(6.0))
    .min_size(Vec2::new(0.0, 24.0));

    if ui.add(btn).clicked() {
        *current = value;
    }
}

fn render_empty_drop_zone(
    ui: &mut egui::Ui,
    enabled: bool,
    trigger_pick_exe: &mut bool,
    trigger_pick_folder: &mut bool,
) {
    let avail = ui.available_size();
    let card_w = (avail.x - 40.0).clamp(320.0, 500.0);
    let card_h = 248.0;
    let top_pad = ((avail.y - card_h) * 0.42).max(16.0);

    ui.vertical_centered(|ui| {
        ui.add_space(top_pad);

        let (rect, _) = ui.allocate_exact_size(Vec2::new(card_w, card_h), egui::Sense::hover());
        let painter = ui.painter();

        // Soft card fill + dashed rounded border
        painter.rect_filled(rect, Rounding::same(14.0), BG_SURFACE_ALT);
        draw_dashed_rounded_rect(
            painter,
            rect,
            14.0,
            Stroke::new(1.5, BORDER_DEFAULT),
            8.0,
            6.0,
        );

        // Vector shield icon inside subtle circular halo
        let icon_center = Pos2::new(rect.center().x, rect.top() + 56.0);
        painter.circle_filled(
            icon_center,
            28.0,
            Color32::from_rgba_unmultiplied(220, 38, 38, 22),
        );
        painter.circle_stroke(
            icon_center,
            28.0,
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(220, 38, 38, 65)),
        );
        draw_shield_icon(painter, icon_center, 15.0, false);

        // Content inside the drop zone rect
        let content_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 24.0, rect.top() + 98.0),
            Pos2::new(rect.right() - 24.0, rect.bottom() - 20.0),
        );

        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(content_rect), |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("No programs blocked yet")
                        .size(17.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Drag & drop any .exe file or program folder here\nto block its Inbound & Outbound network access.",
                    )
                    .size(12.5)
                    .color(TEXT_SECONDARY),
                );
                ui.add_space(18.0);

                ui.horizontal(|ui| {
                    let row_w = 152.0 + 10.0 + 116.0;
                    let pad = ((ui.available_width() - row_w) * 0.5).max(0.0);
                    ui.add_space(pad);

                    if primary_button(
                        ui,
                        "+ Block .exe File(s)",
                        enabled,
                        Vec2::new(152.0, 32.0),
                    )
                    .clicked()
                    {
                        *trigger_pick_exe = true;
                    }
                    ui.add_space(10.0);
                    if secondary_button(ui, "Scan Folder", enabled, Vec2::new(116.0, 32.0))
                        .clicked()
                    {
                        *trigger_pick_folder = true;
                    }
                });
            });
        });
    });
}

fn render_no_matches_state(ui: &mut egui::Ui, clear_filters: &mut bool) {
    let avail = ui.available_size();
    let top_pad = ((avail.y - 140.0) * 0.4).max(24.0);
    ui.vertical_centered(|ui| {
        ui.add_space(top_pad);
        egui::Frame::none()
            .fill(BG_SURFACE_ALT)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::symmetric(32.0, 24.0))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("No matching programs")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Try adjusting your search query or active filter.")
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(14.0);
                    if secondary_button(ui, "Clear Search & Filter", true, Vec2::new(154.0, 30.0))
                        .clicked()
                    {
                        *clear_filters = true;
                    }
                });
            });
    });
}

fn draw_shield_icon(painter: &egui::Painter, center: Pos2, radius: f32, bright: bool) {
    let w = radius * 0.92;
    let h = radius * 1.08;
    let pts = vec![
        Pos2::new(center.x, center.y - h),
        Pos2::new(center.x + w, center.y - h * 0.58),
        Pos2::new(center.x + w * 0.88, center.y + h * 0.16),
        Pos2::new(center.x, center.y + h),
        Pos2::new(center.x - w * 0.88, center.y + h * 0.16),
        Pos2::new(center.x - w, center.y - h * 0.58),
    ];

    let fill = if bright {
        Color32::from_rgba_unmultiplied(220, 38, 38, 70)
    } else {
        Color32::from_rgba_unmultiplied(220, 38, 38, 42)
    };
    let stroke_color = if bright {
        ACCENT_RED_STROKE
    } else {
        Color32::from_rgb(248, 113, 113)
    };

    painter.add(egui::Shape::convex_polygon(
        pts,
        fill,
        Stroke::new(1.8, stroke_color),
    ));

    // Inner block slash
    let slash_r = radius * 0.36;
    painter.circle_stroke(center, slash_r, Stroke::new(1.5, stroke_color));
    let d = slash_r * 0.7;
    painter.line_segment(
        [
            Pos2::new(center.x - d, center.y - d),
            Pos2::new(center.x + d, center.y + d),
        ],
        Stroke::new(1.5, stroke_color),
    );
}

fn draw_dashed_rounded_rect(
    painter: &egui::Painter,
    rect: Rect,
    rounding: f32,
    stroke: Stroke,
    dash_len: f32,
    gap_len: f32,
) {
    let r = rounding.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let mut path: Vec<Pos2> = Vec::new();
    let arc_steps = 6usize;

    // Top-left corner arc (PI to 3*PI/2)
    let tl = Pos2::new(rect.left() + r, rect.top() + r);
    for i in 0..=arc_steps {
        let a = std::f32::consts::PI + (i as f32 / arc_steps as f32) * std::f32::consts::FRAC_PI_2;
        path.push(Pos2::new(tl.x + r * a.cos(), tl.y + r * a.sin()));
    }
    // Top-right corner arc (3*PI/2 to 2*PI)
    let tr = Pos2::new(rect.right() - r, rect.top() + r);
    for i in 0..=arc_steps {
        let a = 1.5 * std::f32::consts::PI
            + (i as f32 / arc_steps as f32) * std::f32::consts::FRAC_PI_2;
        path.push(Pos2::new(tr.x + r * a.cos(), tr.y + r * a.sin()));
    }
    // Bottom-right corner arc (0 to PI/2)
    let br = Pos2::new(rect.right() - r, rect.bottom() - r);
    for i in 0..=arc_steps {
        let a = (i as f32 / arc_steps as f32) * std::f32::consts::FRAC_PI_2;
        path.push(Pos2::new(br.x + r * a.cos(), br.y + r * a.sin()));
    }
    // Bottom-left corner arc (PI/2 to PI)
    let bl = Pos2::new(rect.left() + r, rect.bottom() - r);
    for i in 0..=arc_steps {
        let a = std::f32::consts::FRAC_PI_2
            + (i as f32 / arc_steps as f32) * std::f32::consts::FRAC_PI_2;
        path.push(Pos2::new(bl.x + r * a.cos(), bl.y + r * a.sin()));
    }
    if let Some(&first) = path.first() {
        path.push(first);
    }

    let period = (dash_len + gap_len).max(1.0);
    let mut dist = 0.0f32;

    for seg in path.windows(2) {
        let a = seg[0];
        let b = seg[1];
        let delta = b - a;
        let seg_len = delta.length();
        if seg_len <= f32::EPSILON {
            continue;
        }
        let dir = delta / seg_len;
        let mut cursor = 0.0f32;

        while cursor < seg_len {
            let phase = (dist + cursor) % period;
            if phase < dash_len {
                let draw_len = (dash_len - phase).min(seg_len - cursor);
                let p0 = a + dir * cursor;
                let p1 = a + dir * (cursor + draw_len);
                painter.line_segment([p0, p1], stroke);
                cursor += draw_len;
            } else {
                let skip_len = (period - phase).min(seg_len - cursor);
                cursor += skip_len;
            }
        }
        dist += seg_len;
    }
}

fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

fn direction_badge(ui: &mut egui::Ui, label: &str, rules: &[firewall::RuleRef]) {
    if rules.is_empty() {
        pill_badge(
            ui,
            &format!("{label}: NONE"),
            Color32::from_rgb(26, 33, 45),
            TEXT_MUTED,
        );
    } else if rules.iter().any(|r| r.enabled) {
        pill_badge(
            ui,
            &format!("{label}: BLOCKED"),
            Color32::from_rgb(127, 29, 29),
            Color32::from_rgb(254, 202, 202),
        );
    } else {
        pill_badge(
            ui,
            &format!("{label}: PAUSED"),
            Color32::from_rgb(45, 57, 74),
            Color32::from_rgb(203, 213, 225),
        );
    }
}

fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(fg));
        });
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = None;
    visuals.panel_fill = BG_BASE;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_FAINT;
    visuals.code_bg_color = BG_INPUT;
    visuals.hyperlink_color = ACCENT_BLUE_DOT;
    visuals.warn_fg_color = ACCENT_AMBER_FG;
    visuals.error_fg_color = ACCENT_RED_SOFT;

    visuals.window_rounding = Rounding::same(10.0);
    visuals.window_stroke = Stroke::new(1.0, BORDER_DEFAULT);
    visuals.menu_rounding = Rounding::same(8.0);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 8.0),
        blur: 20.0,
        spread: 0.0,
        color: Color32::from_black_alpha(150),
    };
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 16.0,
        spread: 0.0,
        color: Color32::from_black_alpha(160),
    };

    visuals.selection.bg_fill = Color32::from_rgb(51, 65, 85);
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);

    // Noninteractive widgets (labels, separators, frames, scroll tracks)
    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);

    // Inactive interactive widgets (buttons, ComboBox, checkboxes, TextEdit)
    visuals.widgets.inactive.bg_fill = BG_CONTROL;
    visuals.widgets.inactive.weak_bg_fill = BG_CONTROL;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_DEFAULT);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);

    // Hovered widgets
    visuals.widgets.hovered.bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_CONTROL_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);

    // Active / pressed widgets
    visuals.widgets.active.bg_fill = BG_CONTROL_ACTIVE;
    visuals.widgets.active.weak_bg_fill = BG_CONTROL_ACTIVE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_RED_STROKE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.rounding = Rounding::same(6.0);

    // Open widgets (ComboBox button while popup is open)
    visuals.widgets.open.bg_fill = BG_CONTROL_OPEN;
    visuals.widgets.open.weak_bg_fill = BG_CONTROL_OPEN;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.open.rounding = Rounding::same(6.0);

    // Force dark theme across BOTH Theme::Dark and Theme::Light so Windows Light Mode
    // can never leak light-theme widgets into the app.
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, visuals.clone());
    ctx.set_visuals_of(egui::Theme::Light, visuals);

    ctx.style_mut(|style| {
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.combo_height = 180.0;
        style.spacing.scroll = egui::style::ScrollStyle::thin();
    });
}

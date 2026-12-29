use crate::firewall::{self, BlockDirection, ManagedProgram};
use crate::scanner;
use eframe::egui::{self, Color32, Margin, RichText, Rounding, Stroke, Vec2};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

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
                                "Synced {count} managed program{}.",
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
                    text: format!("Removed all Easy Waller rules for {name}."),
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

    fn spawn_bulk_toggle(&mut self, ctx: &egui::Context, enable: bool) {
        if self.busy || self.programs.is_empty() {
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

        let list = self.programs.clone();
        self.busy = true;
        self.busy_label = if enable {
            "Enabling all managed rules...".to_string()
        } else {
            "Pausing all managed rules...".to_string()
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
        if self.busy || self.programs.is_empty() {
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

        let list = self.programs.clone();
        self.busy = true;
        self.busy_label = "Removing all Easy Waller firewall rules...".to_string();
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

        // Top Header & Controls
        egui::TopBottomPanel::top("header_panel")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(17, 22, 29))
                    .inner_margin(Margin::symmetric(18.0, 14.0))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(34, 43, 56))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Easy Waller")
                                    .size(21.0)
                                    .strong()
                                    .color(Color32::from_rgb(241, 245, 249)),
                            );
                            ui.add_space(6.0);
                            if self.is_elevated {
                                pill_badge(
                                    ui,
                                    "ADMIN",
                                    Color32::from_rgb(20, 83, 45),
                                    Color32::from_rgb(134, 239, 172),
                                );
                            } else {
                                pill_badge(
                                    ui,
                                    "NOT ELEVATED",
                                    Color32::from_rgb(120, 53, 15),
                                    Color32::from_rgb(253, 230, 138),
                                );
                            }
                        });
                        ui.label(
                            RichText::new("Block programs on Inbound + Outbound Windows Firewall in one click")
                                .size(12.0)
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new(RichText::new("Refresh").size(13.0))
                                    .min_size(Vec2::new(76.0, 30.0)),
                            )
                            .clicked()
                        {
                            self.spawn_refresh(ctx);
                        }

                        ui.add_space(6.0);

                        egui::ComboBox::from_id_salt("direction_select")
                            .selected_text(self.direction.label())
                            .width(138.0)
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
                        ui.label(
                            RichText::new("Rule Mode:")
                                .size(12.0)
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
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
                                        .fill(Color32::from_rgb(217, 119, 6));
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

                // Action Bar: Add .exe(s), Scan Folder, Drag-and-drop hint
                ui.horizontal(|ui| {
                    let add_btn = egui::Button::new(
                        RichText::new("+ Block .exe File(s)")
                            .size(13.5)
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(Color32::from_rgb(220, 38, 38))
                    .min_size(Vec2::new(150.0, 34.0));

                    if ui.add_enabled(!self.busy, add_btn).clicked() {
                        if let Some(files) = rfd::FileDialog::new()
                            .set_title("Select executable(s) to block")
                            .add_filter("Programs (*.exe)", &["exe"])
                            .pick_files()
                        {
                            self.spawn_block_paths(ctx, files);
                        }
                    }

                    ui.add_space(8.0);

                    let folder_btn = egui::Button::new(
                        RichText::new("Scan Folder for .exe")
                            .size(13.5)
                            .color(Color32::from_rgb(226, 232, 240)),
                    )
                    .fill(Color32::from_rgb(30, 41, 59))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(51, 65, 85)))
                    .min_size(Vec2::new(155.0, 34.0));

                    if ui.add_enabled(!self.busy, folder_btn).clicked() {
                        if let Some(folder) = rfd::FileDialog::new()
                            .set_title("Select a program folder to scan")
                            .pick_folder()
                        {
                            self.open_folder_scan(folder);
                        }
                    }

                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("Tip: Drag & drop .exe files or folders anywhere onto this window")
                            .size(12.0)
                            .italics()
                            .color(Color32::from_rgb(100, 116, 139)),
                    );
                });
            });

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(15, 20, 26))
                    .inner_margin(Margin::symmetric(18.0, 8.0))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(30, 39, 51))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.busy {
                        ui.spinner();
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&self.busy_label)
                                .size(12.0)
                                .color(Color32::from_rgb(147, 197, 253)),
                        );
                    } else {
                        let color = match self.status.kind {
                            StatusKind::Info => Color32::from_rgb(148, 163, 184),
                            StatusKind::Success => Color32::from_rgb(134, 239, 172),
                            StatusKind::Error => Color32::from_rgb(252, 165, 165),
                        };
                        ui.label(RichText::new(&self.status.text).size(12.0).color(color));
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let total = self.programs.len();
                        let active = self.programs.iter().filter(|p| p.is_any_enabled()).count();
                        ui.label(
                            RichText::new(format!("{active} active / {total} managed"))
                                .size(12.0)
                                .color(Color32::from_rgb(100, 116, 139)),
                        );
                    });
                });
            });

        // Main Central Panel: Filter bar + Managed Programs List
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(12, 16, 22))
                    .inner_margin(Margin::symmetric(18.0, 14.0)),
            )
            .show(ctx, |ui| {
                // Search, filter, and bulk actions row
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Search blocked programs or paths...")
                            .desired_width(260.0),
                    );

                    ui.add_space(8.0);
                    ui.selectable_value(&mut self.filter, FilterMode::All, "All");
                    ui.selectable_value(&mut self.filter, FilterMode::Blocked, "Blocked");
                    ui.selectable_value(&mut self.filter, FilterMode::Paused, "Paused");

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let has_any = !self.programs.is_empty();
                        if ui
                            .add_enabled(
                                !self.busy && has_any,
                                egui::Button::new(
                                    RichText::new("Remove All")
                                        .size(12.0)
                                        .color(Color32::from_rgb(252, 165, 165)),
                                ),
                            )
                            .clicked()
                        {
                            self.confirm_remove_all = true;
                        }
                        if ui
                            .add_enabled(
                                !self.busy && has_any,
                                egui::Button::new(RichText::new("Pause All").size(12.0)),
                            )
                            .clicked()
                        {
                            self.spawn_bulk_toggle(ctx, false);
                        }
                        if ui
                            .add_enabled(
                                !self.busy && has_any,
                                egui::Button::new(RichText::new("Block All").size(12.0)),
                            )
                            .clicked()
                        {
                            self.spawn_bulk_toggle(ctx, true);
                        }
                    });
                });

                ui.add_space(12.0);

                // Filtered list
                let query = self.search.trim().to_ascii_lowercase();
                let filtered: Vec<ManagedProgram> = self
                    .programs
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
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            if self.programs.is_empty() {
                                ui.label(
                                    RichText::new("No programs blocked yet")
                                        .size(18.0)
                                        .strong()
                                        .color(Color32::from_rgb(203, 213, 225)),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(
                                        "Drop any .exe or program folder here, or click '+ Block .exe File(s)' above.",
                                    )
                                    .size(13.0)
                                    .color(Color32::from_rgb(100, 116, 139)),
                                );
                            } else {
                                ui.label(
                                    RichText::new("No matching programs")
                                        .size(16.0)
                                        .color(Color32::from_rgb(148, 163, 184)),
                                );
                            }
                        });
                    });
                } else {
                    let mut action_toggle: Option<(ManagedProgram, bool)> = None;
                    let mut action_remove: Option<ManagedProgram> = None;
                    let mut action_complete_both: Option<PathBuf> = None;

                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for prog in &filtered {
                                egui::Frame::none()
                                    .fill(Color32::from_rgb(20, 27, 36))
                                    .stroke(Stroke::new(1.0, Color32::from_rgb(35, 45, 60)))
                                    .rounding(Rounding::same(8.0))
                                    .inner_margin(Margin::symmetric(14.0, 10.0))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            // Left: Name + Path
                                            ui.vertical(|ui| {
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new(&prog.display_name)
                                                            .size(14.5)
                                                            .strong()
                                                            .color(Color32::from_rgb(241, 245, 249)),
                                                    );
                                                    ui.add_space(6.0);
                                                    direction_badge(ui, "IN", &prog.inbound);
                                                    direction_badge(ui, "OUT", &prog.outbound);
                                                });
                                                ui.label(
                                                    RichText::new(&prog.program_path)
                                                        .size(11.5)
                                                        .color(Color32::from_rgb(100, 116, 139)),
                                                );
                                            });

                                            // Right: Action buttons
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    let remove_btn = egui::Button::new(
                                                        RichText::new("Remove")
                                                            .size(12.0)
                                                            .color(Color32::from_rgb(252, 165, 165)),
                                                    )
                                                    .fill(Color32::from_rgb(55, 24, 29))
                                                    .min_size(Vec2::new(68.0, 28.0));

                                                    if ui
                                                        .add_enabled(!self.busy, remove_btn)
                                                        .clicked()
                                                    {
                                                        action_remove = Some(prog.clone());
                                                    }

                                                    let any_enabled = prog.is_any_enabled();
                                                    let toggle_btn = if any_enabled {
                                                        egui::Button::new(
                                                            RichText::new("Pause")
                                                                .size(12.0)
                                                                .color(Color32::from_rgb(
                                                                    226, 232, 240,
                                                                )),
                                                        )
                                                        .fill(Color32::from_rgb(38, 49, 64))
                                                        .min_size(Vec2::new(64.0, 28.0))
                                                    } else {
                                                        egui::Button::new(
                                                            RichText::new("Block")
                                                                .size(12.0)
                                                                .strong()
                                                                .color(Color32::WHITE),
                                                        )
                                                        .fill(Color32::from_rgb(220, 38, 38))
                                                        .min_size(Vec2::new(64.0, 28.0))
                                                    };

                                                    if ui
                                                        .add_enabled(!self.busy, toggle_btn)
                                                        .clicked()
                                                    {
                                                        action_toggle =
                                                            Some((prog.clone(), !any_enabled));
                                                    }

                                                    if !prog.is_fully_blocked()
                                                        && (prog.inbound.is_none()
                                                            || prog.outbound.is_none())
                                                    {
                                                        let complete_btn = egui::Button::new(
                                                            RichText::new("+ Both")
                                                                .size(12.0)
                                                                .color(Color32::from_rgb(
                                                                    253, 224, 71,
                                                                )),
                                                        )
                                                        .fill(Color32::from_rgb(56, 48, 22))
                                                        .min_size(Vec2::new(60.0, 28.0));

                                                        if ui
                                                            .add_enabled(!self.busy, complete_btn)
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

                                                    let reveal_btn = egui::Button::new(
                                                        RichText::new("Folder")
                                                            .size(12.0)
                                                            .color(Color32::from_rgb(
                                                                148, 163, 184,
                                                            )),
                                                    )
                                                    .min_size(Vec2::new(56.0, 28.0));

                                                    if ui
                                                        .add(reveal_btn)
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
                                ui.add_space(6.0);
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
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(modal.folder.display().to_string())
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        let prev_recursive = modal.recursive;
                        ui.checkbox(&mut modal.recursive, "Include subfolders");
                        if modal.recursive != prev_recursive {
                            let found =
                                scanner::scan_folder_for_exes(&modal.folder, modal.recursive);
                            modal.entries = found.into_iter().map(|p| (p, true)).collect();
                        }

                        ui.add_space(8.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut modal.filter)
                                .hint_text("Filter .exe...")
                                .desired_width(180.0),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Select None").clicked() {
                                for (_, checked) in &mut modal.entries {
                                    *checked = false;
                                }
                            }
                            if ui.button("Select All").clicked() {
                                for (_, checked) in &mut modal.entries {
                                    *checked = true;
                                }
                            }
                        });
                    });

                    ui.separator();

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

                    ui.separator();
                    let selected_count = modal.entries.iter().filter(|(_, c)| *c).count();

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{selected_count} of {} selected ({})",
                                modal.entries.len(),
                                self.direction.label()
                            ))
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let block_btn = egui::Button::new(
                                RichText::new(format!("Block Selected ({selected_count})"))
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(220, 38, 38));

                            if ui.add_enabled(selected_count > 0, block_btn).clicked() {
                                let paths: Vec<PathBuf> = modal
                                    .entries
                                    .iter()
                                    .filter(|(_, c)| *c)
                                    .map(|(p, _)| p.clone())
                                    .collect();
                                modal_block_paths = Some(paths);
                                close_modal = true;
                            }

                            if ui.button("Cancel").clicked() {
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
            egui::Window::new("Remove All Managed Rules?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label(format!(
                        "This will delete all Easy Waller inbound and outbound rules for {} program(s).\nOther Windows Firewall rules will not be touched.",
                        self.programs.len()
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let confirm_btn = egui::Button::new(
                            RichText::new("Yes, Remove All")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(220, 38, 38));
                        if ui.add(confirm_btn).clicked() {
                            self.confirm_remove_all = false;
                            self.spawn_remove_all(ctx);
                        }
                        if ui.button("Cancel").clicked() {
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
                Color32::from_rgba_unmultiplied(15, 23, 42, 210),
            );
            painter.rect_stroke(
                screen_rect.shrink(16.0),
                12.0,
                Stroke::new(2.5, Color32::from_rgb(239, 68, 68)),
            );
            painter.text(
                screen_rect.center(),
                egui::Align2::CENTER_CENTER,
                "Drop .exe files or folders to block (Inbound + Outbound)",
                egui::FontId::proportional(20.0),
                Color32::WHITE,
            );
        }
    }
}

fn direction_badge(ui: &mut egui::Ui, label: &str, rule: &Option<firewall::RuleRef>) {
    match rule {
        Some(r) if r.enabled => {
            pill_badge(
                ui,
                &format!("{label}: BLOCKED"),
                Color32::from_rgb(127, 29, 29),
                Color32::from_rgb(254, 202, 202),
            );
        }
        Some(_) => {
            pill_badge(
                ui,
                &format!("{label}: PAUSED"),
                Color32::from_rgb(51, 65, 85),
                Color32::from_rgb(203, 213, 225),
            );
        }
        None => {
            pill_badge(
                ui,
                &format!("{label}: NONE"),
                Color32::from_rgb(30, 35, 45),
                Color32::from_rgb(100, 116, 139),
            );
        }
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
    visuals.panel_fill = Color32::from_rgb(12, 16, 22);
    visuals.window_fill = Color32::from_rgb(19, 25, 34);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(20, 27, 36);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 41, 59);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 58, 80);
    visuals.widgets.active.bg_fill = Color32::from_rgb(56, 73, 100);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);
    visuals.widgets.active.rounding = Rounding::same(6.0);
    visuals.selection.bg_fill = Color32::from_rgb(185, 28, 28);
    ctx.set_visuals(visuals);
}

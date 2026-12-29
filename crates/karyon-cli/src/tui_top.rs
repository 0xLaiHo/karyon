//! Interactive `ratatui` + `crossterm` terminal dashboard (`karyon top`) with `--once`
//! non-TTY snapshot output preserved for scripts & CI (Ticket 09).

use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use karyon_schema::CapsuleRecord;
use ratatui::backend::{Backend, CrosstermBackend};
#[cfg(test)]
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs};
use ratatui::{Frame, Terminal};
use serde_json::Value;
use std::io;
use std::time::{Duration, Instant};

/// Snapshot of cluster state polled from the Karyon Control Plane API for rendering `karyon top`.
#[derive(Clone, Debug, Default)]
pub struct TopDashboardSnapshot {
    pub api_url: String,
    pub namespace: String,
    pub nodes_json: Value,
    pub capsules: Vec<CapsuleRecord>,
    pub jobs: Vec<Value>,
    pub services: Vec<Value>,
    pub last_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopTab {
    Capsules,
    Nodes,
    Workloads,
}

impl TopTab {
    fn index(self) -> usize {
        match self {
            Self::Capsules => 0,
            Self::Nodes => 1,
            Self::Workloads => 2,
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Capsules => Self::Nodes,
            Self::Nodes => Self::Workloads,
            Self::Workloads => Self::Capsules,
        }
    }
}

struct TuiAppState {
    tab: TopTab,
    table_state: TableState,
}

impl Default for TuiAppState {
    fn default() -> Self {
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        Self {
            tab: TopTab::Capsules,
            table_state,
        }
    }
}

impl TuiAppState {
    fn move_down(&mut self, len: usize) {
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let next = match self.table_state.selected() {
            Some(i) if i + 1 < len => i + 1,
            _ => 0,
        };
        self.table_state.select(Some(next));
    }

    fn move_up(&mut self, len: usize) {
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let next = match self.table_state.selected() {
            Some(0) | None => len - 1,
            Some(i) => i - 1,
        };
        self.table_state.select(Some(next));
    }
}

/// Renders a crisp non-TTY snapshot frame for `karyon top --once` displaying connected Nodes,
/// active Capsules, Namespace, Lifecycle, Generation, and Epoch.
pub fn render_top_frame(
    api_url: &str,
    nodes_json: &Value,
    capsules: &[CapsuleRecord],
) -> String {
    let mut out = String::new();
    out.push_str("========================================================================\n");
    out.push_str(&format!(" KARYON TOP  |  Control API: {api_url}\n"));
    out.push_str("========================================================================\n");

    let node_count = nodes_json
        .get("connectedNodes")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    out.push_str(&format!(
        " Connected Nodes: {node_count}    Capsules: {}\n",
        capsules.len()
    ));
    out.push_str("------------------------------------------------------------------------\n");
    out.push_str(&format!(
        " {:<24} {:<12} {:<10} {:<10} {:>5} {:>5}\n",
        "CAPSULE_ID", "NAMESPACE", "NODE", "LIFECYCLE", "GEN", "EPOCH"
    ));
    out.push_str("------------------------------------------------------------------------\n");
    if capsules.is_empty() {
        out.push_str(" (no capsules in namespace)\n");
    } else {
        for c in capsules {
            out.push_str(&format!(
                " {:<24} {:<12} {:<10} {:<10} {:>5} {:>5}\n",
                truncate(&c.capsule_id.0, 24),
                truncate(&c.namespace.0, 12),
                truncate(&c.node_id.0, 10),
                format!("{:?}", c.lifecycle),
                c.generation,
                c.epoch.0
            ));
        }
    }
    out.push_str("========================================================================\n");
    out
}

/// Renders the `ratatui` widget tree into an offscreen `TestBackend` string buffer (for headless
/// unit/integration testing without requiring an interactive TTY).
#[cfg(test)]
pub fn render_ratatui_snapshot(
    snap: &TopDashboardSnapshot,
    width: u16,
    height: u16,
) -> Result<String, io::Error> {
    let backend = TestBackend::new(width.max(40), height.max(12));
    let mut terminal = Terminal::new(backend)?;
    let mut app = TuiAppState::default();
    terminal.draw(|f| draw_dashboard(f, snap, &mut app))?;
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    Ok(out)
}

fn draw_dashboard(f: &mut Frame<'_>, snap: &TopDashboardSnapshot, app: &mut TuiAppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(2),
        ])
        .split(f.area());

    let node_count = snap
        .nodes_json
        .get("connectedNodes")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " KARYON TOP ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  API: {}  |  NS: {}  |  Nodes: {}  |  Capsules: {}  |  Jobs: {}  |  Services: {}",
            snap.api_url,
            snap.namespace,
            node_count,
            snap.capsules.len(),
            snap.jobs.len(),
            snap.services.len()
        )),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Cluster Summary"));
    f.render_widget(header, chunks[0]);

    let tabs = Tabs::new(vec!["[1] Capsules", "[2] Nodes", "[3] Jobs & Services"])
        .select(app.tab.index())
        .block(Block::default().borders(Borders::ALL).title("View"))
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[1]);

    match app.tab {
        TopTab::Capsules => {
            let rows = snap.capsules.iter().map(|c| {
                Row::new(vec![
                    Cell::from(truncate(&c.capsule_id.0, 26)),
                    Cell::from(truncate(&c.namespace.0, 14)),
                    Cell::from(truncate(&c.node_id.0, 14)),
                    Cell::from(format!("{:?}", c.lifecycle)),
                    Cell::from(c.generation.to_string()),
                    Cell::from(c.epoch.0.to_string()),
                ])
            });
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(28),
                    Constraint::Percentage(16),
                    Constraint::Percentage(16),
                    Constraint::Percentage(18),
                    Constraint::Percentage(10),
                    Constraint::Percentage(12),
                ],
            )
            .header(
                Row::new(vec![
                    "CAPSULE_ID",
                    "NAMESPACE",
                    "NODE",
                    "LIFECYCLE",
                    "GEN",
                    "EPOCH",
                ])
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .block(Block::default().borders(Borders::ALL).title("Active Capsules"))
            .row_highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(table, chunks[2], &mut app.table_state);
        }
        TopTab::Nodes => {
            let caps_arr = snap
                .nodes_json
                .get("capacities")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let rows = caps_arr.iter().map(|n| {
                let nid = n["nodeId"].as_str().unwrap_or("-");
                let online = if n["online"].as_bool().unwrap_or(false) {
                    "online"
                } else {
                    "offline"
                };
                let mem = n["freeMemoryMb"].as_u64().unwrap_or(0);
                let hard_q = if n["supportsHardDiskQuota"].as_bool().unwrap_or(false) {
                    "hard"
                } else {
                    "soft"
                };
                let taints = n["taints"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "none".to_owned());
                Row::new(vec![
                    Cell::from(nid.to_owned()),
                    Cell::from(online.to_owned()),
                    Cell::from(format!("{mem} MiB")),
                    Cell::from(hard_q.to_owned()),
                    Cell::from(taints),
                ])
            });
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(24),
                    Constraint::Percentage(14),
                    Constraint::Percentage(18),
                    Constraint::Percentage(14),
                    Constraint::Percentage(30),
                ],
            )
            .header(
                Row::new(vec!["NODE_ID", "STATUS", "FREE_MEM", "QUOTA", "TAINTS"]).style(
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .block(Block::default().borders(Borders::ALL).title("Cluster Nodes"))
            .row_highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(table, chunks[2], &mut app.table_state);
        }
        TopTab::Workloads => {
            let mut rows = Vec::new();
            for j in &snap.jobs {
                rows.push(Row::new(vec![
                    Cell::from("AgentJob"),
                    Cell::from(j["jobId"].as_str().unwrap_or("-").to_owned()),
                    Cell::from(j["status"].as_str().unwrap_or("-").to_owned()),
                    Cell::from(format!(
                        "candidates={}",
                        j["candidateCount"].as_u64().unwrap_or(0)
                    )),
                ]));
            }
            for s in &snap.services {
                rows.push(Row::new(vec![
                    Cell::from("AgentService"),
                    Cell::from(
                        s["spec"]["workloadId"]
                            .as_str()
                            .or_else(|| s["workloadId"].as_str())
                            .unwrap_or("-")
                            .to_owned(),
                    ),
                    Cell::from("active"),
                    Cell::from(format!(
                        "bindings={}",
                        s["bindings"].as_array().map(Vec::len).unwrap_or(0)
                    )),
                ]));
            }
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(18),
                    Constraint::Percentage(34),
                    Constraint::Percentage(18),
                    Constraint::Percentage(30),
                ],
            )
            .header(
                Row::new(vec!["KIND", "ID", "STATE", "SUMMARY"]).style(
                    Style::default()
                        .fg(Color::Magenta)
                        .add_modifier(Modifier::BOLD),
                ),
            )
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("AgentJobs & AgentServices"),
            )
            .row_highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(table, chunks[2], &mut app.table_state);
        }
    }

    let footer_text = if let Some(err) = &snap.last_error {
        format!(" ERROR: {err}  |  [Tab] Switch  [j/k] Scroll  [r] Refresh  [q] Quit")
    } else {
        " Keys: [Tab/1/2/3] Switch View   [↑/↓ or j/k] Scroll   [r] Refresh   [q / Ctrl-C] Quit"
            .to_owned()
    };
    let footer = Paragraph::new(footer_text).style(Style::default().fg(Color::Gray));
    f.render_widget(footer, chunks[3]);
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_owned()
    } else {
        format!("{}...", &s[..max.saturating_sub(3)])
    }
}

async fn poll_snapshot(
    client: &reqwest::Client,
    base: &str,
    api_key: Option<&str>,
    namespace: &str,
) -> Result<TopDashboardSnapshot, Box<dyn std::error::Error>> {
    let build = |path: &str| {
        let mut req = client
            .get(format!("{base}{path}"))
            .header("X-Karyon-Namespace", namespace);
        if let Some(k) = api_key {
            req = req.bearer_auth(k);
        }
        req
    };

    let nodes_json: Value = build("/v1/nodes").send().await?.error_for_status()?.json().await?;
    let capsules: Vec<CapsuleRecord> = build("/v1/capsules")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let jobs: Vec<Value> = match build("/v1/jobs").send().await {
        Ok(r) if r.status().is_success() => r.json().await.unwrap_or_default(),
        _ => Vec::new(),
    };
    let services: Vec<Value> = match build("/v1/services").send().await {
        Ok(r) if r.status().is_success() => r.json().await.unwrap_or_default(),
        _ => Vec::new(),
    };
    Ok(TopDashboardSnapshot {
        api_url: base.to_owned(),
        namespace: namespace.to_owned(),
        nodes_json,
        capsules,
        jobs,
        services,
        last_error: None,
    })
}

struct TerminalCleanupGuard;

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub async fn run_top_command(
    api_url: &str,
    api_key: Option<&str>,
    namespace: &str,
    once: bool,
    interval_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let base = api_url.trim_end_matches('/');

    if once {
        let snap = poll_snapshot(&client, base, api_key, namespace).await?;
        print!("{}", render_top_frame(base, &snap.nodes_json, &snap.capsules));
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _cleanup = TerminalCleanupGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    run_interactive_loop(
        &mut terminal,
        &client,
        base,
        api_key,
        namespace,
        Duration::from_millis(interval_ms.max(200)),
    )
    .await
}

async fn run_interactive_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    client: &reqwest::Client,
    base: &str,
    api_key: Option<&str>,
    namespace: &str,
    interval: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut app = TuiAppState::default();
    let mut snap = match poll_snapshot(client, base, api_key, namespace).await {
        Ok(s) => s,
        Err(e) => TopDashboardSnapshot {
            api_url: base.to_owned(),
            namespace: namespace.to_owned(),
            last_error: Some(e.to_string()),
            ..Default::default()
        },
    };
    let mut last_poll = Instant::now();

    loop {
        terminal.draw(|f| draw_dashboard(f, &snap, &mut app))?;

        if event::poll(Duration::from_millis(80))?
            && let Event::Key(key) = event::read()?
        {
            match (key.code, key.modifiers) {
                (KeyCode::Char('q'), _) | (KeyCode::Esc, _) => break,
                (KeyCode::Char('c'), m) if m.contains(KeyModifiers::CONTROL) => break,
                (KeyCode::Tab, _) => {
                    app.tab = app.tab.next();
                    app.table_state.select(Some(0));
                }
                (KeyCode::Char('1'), _) => {
                    app.tab = TopTab::Capsules;
                    app.table_state.select(Some(0));
                }
                (KeyCode::Char('2'), _) => {
                    app.tab = TopTab::Nodes;
                    app.table_state.select(Some(0));
                }
                (KeyCode::Char('3'), _) => {
                    app.tab = TopTab::Workloads;
                    app.table_state.select(Some(0));
                }
                (KeyCode::Down, _) | (KeyCode::Char('j'), _) => {
                    let len = current_row_count(&snap, app.tab);
                    app.move_down(len);
                }
                (KeyCode::Up, _) | (KeyCode::Char('k'), _) => {
                    let len = current_row_count(&snap, app.tab);
                    app.move_up(len);
                }
                (KeyCode::Char('r'), _) => {
                    last_poll = Instant::now()
                        .checked_sub(interval)
                        .unwrap_or_else(Instant::now);
                }
                _ => {}
            }
        }

        if last_poll.elapsed() >= interval {
            match poll_snapshot(client, base, api_key, namespace).await {
                Ok(fresh) => snap = fresh,
                Err(e) => snap.last_error = Some(e.to_string()),
            }
            last_poll = Instant::now();
        }
    }
    Ok(())
}

fn current_row_count(snap: &TopDashboardSnapshot, tab: TopTab) -> usize {
    match tab {
        TopTab::Capsules => snap.capsules.len(),
        TopTab::Nodes => snap
            .nodes_json
            .get("capacities")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0),
        TopTab::Workloads => snap.jobs.len() + snap.services.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use karyon_schema::{BudgetPoolId, CapsuleId, CapsuleLifecycle, Epoch, Namespace, NodeId};

    #[test]
    fn ratatui_dashboard_renders_summary_tabs_and_capsules() {
        let snap = TopDashboardSnapshot {
            api_url: "http://127.0.0.1:7788".into(),
            namespace: "team-tui".into(),
            nodes_json: serde_json::json!({
                "connectedNodes": ["node-1"],
                "capacities": [{ "nodeId": "node-1", "online": true, "freeMemoryMb": 4096 }]
            }),
            capsules: vec![CapsuleRecord {
                capsule_id: CapsuleId::new("cap_ratatui_1"),
                namespace: Namespace::new("team-tui"),
                node_id: NodeId::new("node-1"),
                parent_id: None,
                branch_label: None,
                family_baseline_id: "base".into(),
                generation: 2,
                current_generation_id: "gen2".into(),
                epoch: Epoch(3),
                budget_pool_id: BudgetPoolId::new("pool"),
                lifecycle: CapsuleLifecycle::Ready,
                created_at_ms: 0,
                updated_at_ms: 0,
            }],
            jobs: vec![serde_json::json!({ "jobId": "job-1", "status": "RUNNING", "candidateCount": 2 })],
            services: vec![serde_json::json!({ "workloadId": "svc-1", "bindings": [] })],
            last_error: None,
        };
        let rendered = render_ratatui_snapshot(&snap, 120, 24).expect("render ratatui");
        assert!(rendered.contains("KARYON TOP"));
        assert!(rendered.contains("cap_ratatui_1"));
        assert!(rendered.contains("Capsules: 1"));
        assert!(rendered.contains("Jobs: 1"));
        assert!(rendered.contains("Services: 1"));
    }
}

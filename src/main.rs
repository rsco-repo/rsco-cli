mod wire;

use clap::{Parser, Subcommand};
use rsco_proto::{BinVal, Opcode};
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, Duration};
use wire::{clear_creds, empty_map, load_creds, map_val, save_creds, WireClient};

#[derive(Parser)]
#[command(
    name = "rsco",
    version,
    about = "RSCO Cloud CLI — Manage domains, subdomains, business mail, calendar, bookings & workplace over encrypted binary wire"
)]
struct Cli {
    /// Platform origin (default: https://rsco.cc.cd or $RSCO_ENDPOINT)
    #[arg(long, global = true)]
    endpoint: Option<String>,

    /// Active workspace ID override
    #[arg(long, global = true)]
    workspace: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate via browser device approval, terminal login, or new startup signup
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Interactive end-to-end startup onboarding wizard (auth, workspace, domain/subdomain, DNS, mailbox)
    Init,
    /// Manage organizations / workspaces
    Workspace {
        #[command(subcommand)]
        action: WorkspaceCmd,
    },
    /// Manage custom domains, instant subdomains, DNS guides & live verification
    Domain {
        #[command(subcommand)]
        action: DomainCmd,
    },
    /// Manage custom email mailboxes & catch-all routing
    Mailbox {
        #[command(subcommand)]
        action: MailboxCmd,
    },
    /// Read, search & send business emails from terminal
    Mail {
        #[command(subcommand)]
        action: MailCmd,
    },
    /// Manage calendar events & shareable booking links
    Calendar {
        #[command(subcommand)]
        action: CalendarCmd,
    },
    /// Manage tasks & project tracking
    Task {
        #[command(subcommand)]
        action: TaskCmd,
    },
    /// Check platform edge health & infrastructure status
    Status,
}

#[derive(Subcommand)]
enum AuthCmd {
    /// Sign in with email + password or browser approval (--web)
    Login {
        #[arg(long)]
        web: bool,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        totp: Option<String>,
    },
    /// Create a free startup organization & verify email
    Signup {
        #[arg(long)]
        name: String,
        #[arg(long)]
        org: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
    },
    /// Verify email verification code
    Verify {
        #[arg(long)]
        email: String,
        #[arg(long)]
        code: String,
    },
    /// Show currently signed-in account and default workspace
    Whoami,
    /// Sign out and clear local encrypted CLI session
    Logout,
}

#[derive(Subcommand)]
enum WorkspaceCmd {
    /// List workspaces you belong to
    List,
    /// Create a new free workspace
    Create { name: String, slug: Option<String> },
    /// Switch active default workspace by ID or slug
    Use { id_or_slug: String },
    /// Invite a teammate to the active workspace
    Invite {
        email: String,
        #[arg(long, default_value = "member")]
        role: String,
    },
}

#[derive(Subcommand)]
enum DomainCmd {
    /// List onboarded domains and subdomains
    List,
    /// Add a custom domain/subdomain (acme.com) or claim instant subdomain (--sub yourteam)
    Add {
        domain: String,
        #[arg(long)]
        sub: bool,
        #[arg(long, default_value = "bounce")]
        mail_from: String,
    },
    /// Print step-by-step white-labeled DNS records required for a domain
    Dns { domain: String },
    /// Run live real-time DNS verification for a domain ID or hostname
    Verify { domain_or_id: String },
}

#[derive(Subcommand)]
enum MailboxCmd {
    /// List mailboxes in the active workspace
    List,
    /// Create a mailbox (e.g. support@yourdomain.com)
    Create {
        address: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Set a mailbox as catch-all for its domain
    CatchAll { mailbox_id: String, domain_id: String },
}

#[derive(Subcommand)]
enum MailCmd {
    /// List messages in inbox/sent/drafts/archive
    List {
        #[arg(long, default_value = "inbox")]
        folder: String,
        #[arg(long)]
        mailbox: Option<String>,
    },
    /// Read a message by ID
    Read { id: String },
    /// Search tenant messages across full-text index
    Search { query: String },
    /// Send an email via RSCO Mail Relay
    Send {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        body: String,
    },
    /// Send a 1-click Sandbox verification email to an external recipient
    VerifyRecipient { email: String },
}

#[derive(Subcommand)]
enum CalendarCmd {
    /// List upcoming calendar events
    List,
    /// Schedule a calendar event (timestamps in Unix seconds; defaults to +1h for 30m)
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        start: Option<i64>,
        #[arg(long)]
        end: Option<i64>,
        #[arg(long, default_value = "UTC")]
        tz: String,
        #[arg(long, default_value = "RSCO Meeting Room")]
        location: String,
        #[arg(long)]
        guests: Option<String>,
    },
    /// Create a shareable public booking page (cal.rsco.cc.cd/book/<slug>)
    BookingCreate {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        title: String,
        #[arg(long, default_value_t = 30)]
        duration: i64,
        #[arg(long, default_value = "UTC")]
        tz: String,
    },
    /// List active shareable booking links
    Bookings,
}

#[derive(Subcommand)]
enum TaskCmd {
    /// List workspace tasks
    List,
    /// Create a task
    Create {
        title: String,
        #[arg(long, default_value = "medium")]
        priority: String,
    },
    /// Update task progress (0..100)
    Progress { id: String, pct: i64 },
}

fn prompt(label: &str) -> Result<String, String> {
    print!("{label}: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut s = String::new();
    io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim().to_string())
}

fn print_dns_guide(dom: &BinVal, root_domain: &str) {
    let host = dom.get_str("domain").unwrap_or("");
    let tok = dom.get_str("verify_token").unwrap_or("");
    let region = dom.get_str("aws_region").unwrap_or("ap-south-1");
    let mf = dom.get_str("mail_from_sub").unwrap_or("bounce");
    let dk_raw = dom.get_str("dkim_tokens_json").unwrap_or("[]");
    let dk_tokens: Vec<String> = serde_json::from_str(dk_raw).unwrap_or_default();

    println!("\nDNS Setup Guide for {host}:");
    if tok == "rsco-verification=subdomain-verified" || tok == "rsco-verification=root-verified" {
        println!("  [AUTO-VERIFIED] Managed subdomain — all DNS records handled automatically.");
        return;
    }
    println!("  1) Ownership TXT:");
    println!("     Type: TXT   Name: {host}   Value: \"{tok}\"");
    println!("  2) White-Label SPF:");
    println!("     Type: TXT   Name: {host}   Value: \"v=spf1 include:_spf.{root_domain} ~all\"");
    println!("     Type: TXT   Name: {mf}.{host}   Value: \"v=spf1 include:_spf.{root_domain} ~all\"");
    println!("  3) DKIM Authentication:");
    if dk_tokens.is_empty() {
        println!("     (Relay DKIM tokens will appear automatically once cloud relay keys are attached)");
    } else {
        for t in &dk_tokens {
            println!("     Type: CNAME Name: {t}._domainkey.{host} Value: {t}.dkim.amazonses.com");
        }
    }
    println!("  4) Inbound Mail Exchange (MX):");
    println!("     Type: MX (10) Name: {host} Value: inbound-smtp.{region}.amazonaws.com");
    println!("     Type: MX (83) Name: {host} Value: route1.mx.cloudflare.net");
    println!("  5) DMARC Policy:");
    println!("     Type: TXT   Name: _dmarc.{host}   Value: \"v=DMARC1; p=none; rua=mailto:dmarc@{root_domain}\"");
}

async fn resolve_ws(client: &mut WireClient, override_ws: Option<&str>) -> Result<String, String> {
    if let Some(w) = override_ws {
        return Ok(w.to_string());
    }
    if !client.creds.workspace_id.is_empty() {
        return Ok(client.creds.workspace_id.clone());
    }
    let boot = client.call(Opcode::MailBootstrap, empty_map()).await?;
    let ws = boot
        .get_str("active_workspace_id")
        .ok_or_else(|| "no active workspace; sign in first with `rsco auth login`".to_string())?
        .to_string();
    let slug = boot.get_str("active_org_slug").unwrap_or("rsco").to_string();
    client.creds.workspace_id = ws.clone();
    client.creds.workspace_slug = slug;
    let _ = save_creds(&client.creds);
    Ok(ws)
}

async fn do_web_login(client: &mut WireClient) -> Result<(), String> {
    let start = client
        .call(
            Opcode::CliAuthStart,
            map_val([("device", BinVal::Str("RSCO CLI".into()))]),
        )
        .await?;
    let code = start.get_str("code").unwrap_or("").to_string();
    let url = start.get_str("verify_url").unwrap_or("").to_string();
    println!("\nOpen this URL in your browser to sign in and approve your CLI session:");
    println!("  {url}");
    println!("Device confirmation code: {code}\nWaiting for approval (up to 5 minutes)...");

    for _ in 0..100 {
        sleep(Duration::from_secs(3)).await;
        match client
            .call(Opcode::CliAuthPoll, map_val([("code", BinVal::Str(code.clone()))]))
            .await
        {
            Ok(resp) => {
                if resp.get_str("status") == Some("approved") {
                    if let Some(ck) = resp.get_str("session_cookie") {
                        let first = ck.split(';').next().unwrap_or("");
                        if !first.is_empty() {
                            client.creds.sid_cookie = first.to_string();
                        }
                    }
                    if let Some(u) = resp.get("user") {
                        client.creds.email = u.get_str("email").unwrap_or("").to_string();
                    }
                    save_creds(&client.creds)?;
                    let ws = resolve_ws(client, None).await.unwrap_or_default();
                    println!("Authenticated as {} (workspace: {ws})", client.creds.email);
                    return Ok(());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err("CLI login timed out; retry `rsco auth login --web`".into())
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let creds = load_creds(cli.endpoint.as_deref());
    let root_domain = creds
        .endpoint
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("rsco.cc.cd")
        .to_string();
    let mut client = WireClient::new(creds)?;

    match cli.command {
        Commands::Status => {
            let pong = client.call(Opcode::Ping, empty_map()).await?;
            println!(
                "RSCO Edge OK | edge_colo={} | time={}",
                pong.get_str("colo").unwrap_or("EDGE"),
                pong.get_i64("pong").unwrap_or(0)
            );
            if !client.creds.sid_cookie.is_empty() {
                if let Ok(inf) = client.call(Opcode::InfraStatus, empty_map()).await {
                    if let Some(i) = inf.get("infra") {
                        println!(
                            "Free Startup Mode: {} | Relay: {} | Vault: {} | Indexer: {} | EventDB: {}",
                            i.get_bool("free_startup_mode").unwrap_or(true),
                            i.get_bool("ses_ready").unwrap_or(false),
                            i.get_bool("s3_ready").unwrap_or(false),
                            i.get_bool("lambda_ready").unwrap_or(false),
                            i.get_bool("ddb_ready").unwrap_or(false),
                        );
                    }
                }
            }
        }
        Commands::Auth { action } => match action {
            AuthCmd::Login {
                web,
                email,
                password,
                totp,
            } => {
                if web {
                    do_web_login(&mut client).await?;
                } else {
                    let em = match email {
                        Some(v) => v,
                        None => prompt("Email or mailbox")?,
                    };
                    let pw = match password {
                        Some(v) => v,
                        None => prompt("Password")?,
                    };
                    let res = client
                        .call(
                            Opcode::Login,
                            map_val([
                                ("email", BinVal::Str(em.clone())),
                                ("password", BinVal::Str(pw)),
                                ("totp", BinVal::Str(totp.unwrap_or_default())),
                            ]),
                        )
                        .await?;
                    if res.get_bool("needs_verify") == Some(true) {
                        println!("Verify email first using: rsco auth verify --email {em} --code <6-digit>");
                        return Ok(());
                    }
                    client.creds.email = res
                        .get("user")
                        .and_then(|u| u.get_str("email"))
                        .unwrap_or(&em)
                        .to_string();
                    save_creds(&client.creds)?;
                    let ws = resolve_ws(&mut client, None).await.unwrap_or_default();
                    println!("Signed in cleanly as {} (workspace: {ws})", client.creds.email);
                }
            }
            AuthCmd::Signup {
                name,
                org,
                email,
                password,
            } => {
                let res = client
                    .call(
                        Opcode::Signup,
                        map_val([
                            ("display_name", BinVal::Str(name)),
                            ("org_name", BinVal::Str(org)),
                            ("email", BinVal::Str(email.clone())),
                            ("password", BinVal::Str(password)),
                        ]),
                    )
                    .await?;
                println!("{}", res.get_str("msg").unwrap_or("Account created"));
                println!("Next run: rsco auth verify --email {email} --code <6-digit-code>");
            }
            AuthCmd::Verify { email, code } => {
                client
                    .call(
                        Opcode::VerifyEmail,
                        map_val([("email", BinVal::Str(email)), ("code", BinVal::Str(code))]),
                    )
                    .await?;
                println!("Email verified! Now run: rsco auth login");
            }
            AuthCmd::Whoami => {
                let me = client.call(Opcode::Me, empty_map()).await?;
                if me.get_bool("authenticated") != Some(true) {
                    println!("Not signed in. Run `rsco auth login --web` or `rsco auth login`.");
                } else if let Some(u) = me.get("user") {
                    println!(
                        "User: {} ({}) | Role: {} | Default Workspace: {}",
                        u.get_str("email").unwrap_or(""),
                        u.get_str("display_name").unwrap_or(""),
                        u.get_str("role").unwrap_or("user"),
                        client.creds.workspace_id
                    );
                }
            }
            AuthCmd::Logout => {
                let _ = client.call(Opcode::Logout, empty_map()).await;
                clear_creds()?;
                println!("Signed out cleanly and removed local credentials.");
            }
        },
        Commands::Init => {
            println!("=== RSCO Cloud Startup Guided Setup ===");
            let me = client.call(Opcode::Me, empty_map()).await?;
            if me.get_bool("authenticated") != Some(true) {
                let method = prompt("Sign in with [1] Browser (--web) or [2] Email/Password [1/2]")?;
                if method == "2" {
                    let em = prompt("Email or mailbox")?;
                    let pw = prompt("Password")?;
                    client
                        .call(
                            Opcode::Login,
                            map_val([("email", BinVal::Str(em)), ("password", BinVal::Str(pw))]),
                        )
                        .await?;
                } else {
                    do_web_login(&mut client).await?;
                }
            }
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            println!("Active Workspace: {ws_id}");

            let add_mode = prompt("Domain mode: [1] Claim free instant subdomain (*.) OR [2] Add custom domain/subdomain [1/2]")?;
            let raw_dom = prompt(if add_mode == "1" {
                "Choose subdomain prefix (e.g. myteam)"
            } else {
                "Enter your domain or subdomain (e.g. acme.com or mail.acme.com)"
            })?;
            let domain = if add_mode == "1" && !raw_dom.contains('.') {
                format!("{raw_dom}.{root_domain}")
            } else {
                raw_dom
            };
            let added = client
                .call(
                    Opcode::AddMailDomain,
                    map_val([
                        ("workspace_id", BinVal::Str(ws_id.clone())),
                        ("domain", BinVal::Str(domain.clone())),
                        ("mail_from_sub", BinVal::Str("bounce".into())),
                    ]),
                )
                .await?;
            let dom_val = added.get("domain").cloned().unwrap_or(BinVal::Null);
            let dom_id = dom_val.get_str("id").unwrap_or("").to_string();
            print_dns_guide(&dom_val, &root_domain);

            let local = prompt("\nCreate first mailbox local part (e.g. hello, team, founder)")?;
            let mbx = client
                .call(
                    Opcode::CreateMailbox,
                    map_val([
                        ("workspace_id", BinVal::Str(ws_id.clone())),
                        ("domain_id", BinVal::Str(dom_id.clone())),
                        ("local_part", BinVal::Str(local.clone())),
                    ]),
                )
                .await?;
            println!(
                "Created mailbox: {} (ID: {})",
                mbx.get_str("address").unwrap_or(""),
                mbx.get_str("id").unwrap_or("")
            );
            println!(
                "\nSetup complete! Open https://mail.{root_domain}/inbox or verify custom DNS anytime via `rsco domain verify {domain}`."
            );
        }
        Commands::Workspace { action } => match action {
            WorkspaceCmd::List => {
                let res = client.call(Opcode::ListWorkspaces, empty_map()).await?;
                if let Some(BinVal::Arr(items)) = res.get("items") {
                    for w in items {
                        println!(
                            "{} | slug={} | {} | tier={}",
                            w.get_str("id").unwrap_or(""),
                            w.get_str("slug").unwrap_or(""),
                            w.get_str("name").unwrap_or(""),
                            w.get_str("plan_tier").unwrap_or("free")
                        );
                    }
                }
            }
            WorkspaceCmd::Create { name, slug } => {
                let sl = slug.unwrap_or_else(|| {
                    name.to_lowercase()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                        .collect()
                });
                let res = client
                    .call(
                        Opcode::CreateWorkspace,
                        map_val([("name", BinVal::Str(name)), ("slug", BinVal::Str(sl))]),
                    )
                    .await?;
                let id = res.get_str("id").unwrap_or("").to_string();
                client.creds.workspace_id = id.clone();
                save_creds(&client.creds)?;
                println!("Created & switched to workspace {id}");
            }
            WorkspaceCmd::Use { id_or_slug } => {
                let res = client.call(Opcode::ListWorkspaces, empty_map()).await?;
                if let Some(BinVal::Arr(items)) = res.get("items") {
                    if let Some(found) = items.iter().find(|w| {
                        w.get_str("id") == Some(&id_or_slug)
                            || w.get_str("slug") == Some(&id_or_slug)
                    }) {
                        client.creds.workspace_id = found.get_str("id").unwrap_or("").to_string();
                        client.creds.workspace_slug = found.get_str("slug").unwrap_or("").to_string();
                        save_creds(&client.creds)?;
                        println!("Switched active workspace to {}", client.creds.workspace_id);
                        return Ok(());
                    }
                }
                return Err(format!("workspace '{id_or_slug}' not found"));
            }
            WorkspaceCmd::Invite { email, role } => {
                let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
                client
                    .call(
                        Opcode::InviteMember,
                        map_val([
                            ("workspace_id", BinVal::Str(ws_id)),
                            ("email", BinVal::Str(email.clone())),
                            ("role", BinVal::Str(role)),
                        ]),
                    )
                    .await?;
                println!("Invited {email}");
            }
        },
        Commands::Domain { action } => {
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            match action {
                DomainCmd::List => {
                    let res = client
                        .call(Opcode::ListMailDomains, map_val([("workspace_id", BinVal::Str(ws_id))]))
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for d in items {
                            println!(
                                "{} | {} | TXT:{} MX:{} DKIM:{} SPF:{} DMARC:{}",
                                d.get_str("id").unwrap_or(""),
                                d.get_str("domain").unwrap_or(""),
                                d.get_i64("txt_verified").unwrap_or(0),
                                d.get_i64("mx_verified").unwrap_or(0),
                                d.get_i64("dkim_verified").unwrap_or(0),
                                d.get_i64("spf_verified").unwrap_or(0),
                                d.get_i64("dmarc_verified").unwrap_or(0),
                            );
                        }
                    }
                }
                DomainCmd::Add {
                    domain,
                    sub,
                    mail_from,
                } => {
                    let target = if sub && !domain.contains('.') {
                        format!("{domain}.{root_domain}")
                    } else {
                        domain
                    };
                    let res = client
                        .call(
                            Opcode::AddMailDomain,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("domain", BinVal::Str(target)),
                                ("mail_from_sub", BinVal::Str(mail_from)),
                            ]),
                        )
                        .await?;
                    let dom = res.get("domain").cloned().unwrap_or(BinVal::Null);
                    println!("Domain registered: {}", dom.get_str("id").unwrap_or(""));
                    print_dns_guide(&dom, &root_domain);
                }
                DomainCmd::Dns { domain } => {
                    let res = client
                        .call(Opcode::ListMailDomains, map_val([("workspace_id", BinVal::Str(ws_id))]))
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        if let Some(d) = items.iter().find(|x| {
                            x.get_str("domain") == Some(&domain) || x.get_str("id") == Some(&domain)
                        }) {
                            print_dns_guide(d, &root_domain);
                            return Ok(());
                        }
                    }
                    return Err(format!("domain '{domain}' not found in workspace"));
                }
                DomainCmd::Verify { domain_or_id } => {
                    let list = client
                        .call(
                            Opcode::ListMailDomains,
                            map_val([("workspace_id", BinVal::Str(ws_id.clone()))]),
                        )
                        .await?;
                    let dom_id = if let Some(BinVal::Arr(items)) = list.get("items") {
                        items
                            .iter()
                            .find(|x| {
                                x.get_str("id") == Some(&domain_or_id)
                                    || x.get_str("domain") == Some(&domain_or_id)
                            })
                            .and_then(|x| x.get_str("id"))
                            .unwrap_or(&domain_or_id)
                            .to_string()
                    } else {
                        domain_or_id
                    };
                    let res = client
                        .call(
                            Opcode::VerifyMailDomain,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("id", BinVal::Str(dom_id)),
                            ]),
                        )
                        .await?;
                    if let Some(ch) = res.get("checks") {
                        println!(
                            "DNS Checks => TXT:{} MX:{} DKIM:{} ({}/{}) SPF:{} DMARC:{}",
                            ch.get_bool("txt").unwrap_or(false),
                            ch.get_bool("mx").unwrap_or(false),
                            ch.get_bool("dkim").unwrap_or(false),
                            ch.get_i64("dkim_matched").unwrap_or(0),
                            ch.get_i64("dkim_expected").unwrap_or(0),
                            ch.get_bool("spf").unwrap_or(false),
                            ch.get_bool("dmarc").unwrap_or(false),
                        );
                    }
                }
            }
        }
        Commands::Mailbox { action } => {
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            match action {
                MailboxCmd::List => {
                    let res = client
                        .call(Opcode::ListMailboxes, map_val([("workspace_id", BinVal::Str(ws_id))]))
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for m in items {
                            println!(
                                "{} | {} | catch_all={} | status={}",
                                m.get_str("id").unwrap_or(""),
                                m.get_str("address").unwrap_or(""),
                                m.get_i64("is_catch_all").unwrap_or(0),
                                m.get_str("status").unwrap_or("active")
                            );
                        }
                    }
                }
                MailboxCmd::Create { address, name } => {
                    let (local, dom_host) = address
                        .split_once('@')
                        .ok_or_else(|| "provide full address like team@yourdomain.com".to_string())?;
                    let doms = client
                        .call(
                            Opcode::ListMailDomains,
                            map_val([("workspace_id", BinVal::Str(ws_id.clone()))]),
                        )
                        .await?;
                    let dom_id = doms
                        .get("items")
                        .and_then(|v| match v {
                            BinVal::Arr(arr) => arr
                                .iter()
                                .find(|d| d.get_str("domain") == Some(dom_host))
                                .and_then(|d| d.get_str("id"))
                                .map(|s| s.to_string()),
                            _ => None,
                        })
                        .ok_or_else(|| format!("domain '{dom_host}' not registered in workspace"))?;
                    let res = client
                        .call(
                            Opcode::CreateMailbox,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("domain_id", BinVal::Str(dom_id)),
                                ("local_part", BinVal::Str(local.to_string())),
                                (
                                    "display_name",
                                    BinVal::Str(name.unwrap_or_else(|| local.to_string())),
                                ),
                            ]),
                        )
                        .await?;
                    println!(
                        "Created mailbox {} ({})",
                        res.get_str("address").unwrap_or(""),
                        res.get_str("id").unwrap_or("")
                    );
                }
                MailboxCmd::CatchAll {
                    mailbox_id,
                    domain_id,
                } => {
                    client
                        .call(
                            Opcode::UpdateMailbox,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("id", BinVal::Str(mailbox_id)),
                                ("set_catch_all_domain_id", BinVal::Str(domain_id)),
                            ]),
                        )
                        .await?;
                    println!("Catch-all mailbox updated.");
                }
            }
        }
        Commands::Mail { action } => {
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            match action {
                MailCmd::List { folder, mailbox } => {
                    let mbx_id = if let Some(m) = mailbox {
                        m
                    } else {
                        let b = client
                            .call(
                                Opcode::MailBootstrap,
                                map_val([("workspace_id", BinVal::Str(ws_id.clone()))]),
                            )
                            .await?;
                        b.get_str("active_mailbox_id").unwrap_or("").to_string()
                    };
                    let res = client
                        .call(
                            Opcode::ListMessages,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("mailbox_id", BinVal::Str(mbx_id)),
                                ("folder", BinVal::Str(folder)),
                            ]),
                        )
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for m in items {
                            println!(
                                "{} | {} | {}",
                                m.get_str("id").unwrap_or(""),
                                m.get_str("from_addr").unwrap_or(""),
                                m.get_str("subject").unwrap_or("")
                            );
                        }
                    }
                }
                MailCmd::Read { id } => {
                    let res = client
                        .call(
                            Opcode::GetMessage,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("id", BinVal::Str(id)),
                            ]),
                        )
                        .await?;
                    if let Some(m) = res.get("message") {
                        println!("Subject: {}", m.get_str("subject").unwrap_or(""));
                        println!("From: {}", m.get_str("from_addr").unwrap_or(""));
                        println!("To: {}", m.get_str("to_json").unwrap_or(""));
                        println!("\n{}", m.get_str("text_body").unwrap_or(""));
                    }
                }
                MailCmd::Search { query } => {
                    let res = client
                        .call(
                            Opcode::SearchMail,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("q", BinVal::Str(query)),
                            ]),
                        )
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for m in items {
                            println!(
                                "{} | {} | {}",
                                m.get_str("id").unwrap_or(""),
                                m.get_str("from_addr").unwrap_or(""),
                                m.get_str("subject").unwrap_or("")
                            );
                        }
                    }
                }
                MailCmd::Send {
                    from,
                    to,
                    subject,
                    body,
                } => {
                    let mbx_id = if let Some(f) = from {
                        f
                    } else {
                        let b = client
                            .call(
                                Opcode::MailBootstrap,
                                map_val([("workspace_id", BinVal::Str(ws_id.clone()))]),
                            )
                            .await?;
                        b.get_str("active_mailbox_id").unwrap_or("").to_string()
                    };
                    let res = client
                        .call(
                            Opcode::SendEmail,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("mailbox_id", BinVal::Str(mbx_id)),
                                ("to", BinVal::Str(to)),
                                ("subject", BinVal::Str(subject)),
                                ("text_body", BinVal::Str(body)),
                            ]),
                        )
                        .await?;
                    println!(
                        "Mail {} | status={} | id={}",
                        res.get_str("id").unwrap_or(""),
                        res.get_str("delivery_status").unwrap_or(""),
                        res.get_str("ses_message_id").unwrap_or("")
                    );
                    let d_err = res.get_str("delivery_error").unwrap_or("");
                    if !d_err.is_empty() {
                        println!("Notice: {d_err}");
                    }
                }
                MailCmd::VerifyRecipient { email } => {
                    let res = client
                        .call(
                            Opcode::VerifySandboxRecipient,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("email", BinVal::Str(email)),
                            ]),
                        )
                        .await?;
                    println!(
                        "Recipient {} | status={}",
                        res.get_str("email").unwrap_or(""),
                        res.get_str("status").unwrap_or("")
                    );
                }
            }
        }
        Commands::Calendar { action } => {
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            match action {
                CalendarCmd::List => {
                    let res = client
                        .call(
                            Opcode::ListCalendarEvents,
                            map_val([("workspace_id", BinVal::Str(ws_id))]),
                        )
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for e in items {
                            println!(
                                "{} | {} | start={} end={} tz={}",
                                e.get_str("id").unwrap_or(""),
                                e.get_str("title").unwrap_or(""),
                                e.get_i64("starts_at").unwrap_or(0),
                                e.get_i64("ends_at").unwrap_or(0),
                                e.get_str("timezone").unwrap_or("UTC"),
                            );
                        }
                    }
                }
                CalendarCmd::Create {
                    title,
                    start,
                    end,
                    tz,
                    location,
                    guests,
                } => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let st = start.unwrap_or(now + 3600);
                    let en = end.unwrap_or(st + 1800);
                    let res = client
                        .call(
                            Opcode::CreateCalendarEvent,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("title", BinVal::Str(title)),
                                ("starts_at", BinVal::Int(st)),
                                ("ends_at", BinVal::Int(en)),
                                ("timezone", BinVal::Str(tz)),
                                ("location", BinVal::Str(location)),
                                ("attendees_csv", BinVal::Str(guests.unwrap_or_default())),
                            ]),
                        )
                        .await?;
                    println!("Scheduled event {}", res.get_str("id").unwrap_or(""));
                }
                CalendarCmd::BookingCreate {
                    slug,
                    title,
                    duration,
                    tz,
                } => {
                    let res = client
                        .call(
                            Opcode::SaveBookingLink,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("slug", BinVal::Str(slug)),
                                ("title", BinVal::Str(title)),
                                ("duration_mins", BinVal::Int(duration)),
                                ("timezone", BinVal::Str(tz)),
                            ]),
                        )
                        .await?;
                    println!(
                        "Booking link active: https://cal.{root_domain}/book/{}",
                        res.get_str("slug").unwrap_or("")
                    );
                }
                CalendarCmd::Bookings => {
                    let res = client
                        .call(Opcode::ListBookingLinks, map_val([("workspace_id", BinVal::Str(ws_id))]))
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for b in items {
                            println!(
                                "{} | {} ({}m) => https://cal.{root_domain}/book/{}",
                                b.get_str("id").unwrap_or(""),
                                b.get_str("title").unwrap_or(""),
                                b.get_i64("duration_mins").unwrap_or(30),
                                b.get_str("slug").unwrap_or("")
                            );
                        }
                    }
                }
            }
        }
        Commands::Task { action } => {
            let ws_id = resolve_ws(&mut client, cli.workspace.as_deref()).await?;
            match action {
                TaskCmd::List => {
                    let res = client
                        .call(Opcode::ListTasks, map_val([("workspace_id", BinVal::Str(ws_id))]))
                        .await?;
                    if let Some(BinVal::Arr(items)) = res.get("items") {
                        for t in items {
                            println!(
                                "{} | {} | {}% | {}",
                                t.get_str("id").unwrap_or(""),
                                t.get_str("title").unwrap_or(""),
                                t.get_i64("progress_pct").unwrap_or(0),
                                t.get_str("status").unwrap_or("")
                            );
                        }
                    }
                }
                TaskCmd::Create { title, priority } => {
                    let res = client
                        .call(
                            Opcode::CreateTask,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("title", BinVal::Str(title)),
                                ("priority", BinVal::Str(priority)),
                            ]),
                        )
                        .await?;
                    println!("Task created: {}", res.get_str("id").unwrap_or(""));
                }
                TaskCmd::Progress { id, pct } => {
                    let st = if pct >= 100 { "done" } else { "in_progress" };
                    client
                        .call(
                            Opcode::UpdateTask,
                            map_val([
                                ("workspace_id", BinVal::Str(ws_id)),
                                ("id", BinVal::Str(id)),
                                ("progress_pct", BinVal::Int(pct)),
                                ("status", BinVal::Str(st.into())),
                            ]),
                        )
                        .await?;
                    println!("Updated progress to {pct}%");
                }
            }
        }
    }
    Ok(())
}

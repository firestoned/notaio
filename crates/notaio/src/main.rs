// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Notaio: validates SandboxProfile, SandboxPolicy and KnobGrant objects, compiles each
//! policy into a signed, versioned bundle and publishes it. It holds no hypervisor credentials and
//! no agent traffic ever reaches it. See docs/architecture.md.
//!
//! One binary, the roles as subcommands (ADR-0006): `notaio controller` runs the controller,
//! `notaio lint` checks policy files for pull requests.

mod audience;
mod error;
mod reconcile;
mod signer;
mod traps;

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;
use futures::StreamExt;
use jiff::{SignedDuration, Timestamp};
use kube::api::DynamicObject;
use kube::runtime::controller::Controller;
use kube::runtime::events::{Recorder, Reporter};
use kube::runtime::reflector::{self, ObjectRef, Store};
use kube::runtime::{watcher, WatchStreamExt};
use kube::{Api, Client};
use notaio::cli::{
    audience_platform_namespace, bundle_lifetime_seconds, removed_bundle_schema, Cli, Command,
    Format, LintArgs, DEFAULT_NAMESPACE, ENV_AUDIENCE_PLATFORM_NAMESPACE, ENV_BUNDLE_LIFETIME,
    ENV_BUNDLE_SCHEMA, ENV_HTTP_ADDR, ENV_LOG_JSON, ENV_NAMESPACE, ENV_POD_NAME,
    ENV_TLS_REQUIRE_PQ, ENV_TRAP_CATALOGUE,
};
use notaio::decode;
use notaio::http::Observed;
use notaio::include::related;
use notaio::leader::{wait_for_cache, while_holding, Elector, LeadError, CACHE_FILL_TIMEOUT};
use notaio::metrics::{Counters, Snapshot, SIGNER_DEVELOPMENT, SIGNER_NONE};
use notaio::watch::deserves_warning;
use sandboxpolicy_api::{
    ExposureCeiling, KnobGrant, SandboxAudience, SandboxPolicy, SandboxProfile,
    SandboxTrapCatalogue,
};
use sandboxpolicy_core::ceilings::Ceilings;
use tracing_subscriber::EnvFilter;

use audience::{error_audience, reconcile_audience, AudienceCtx};
use reconcile::{error_policy, reconcile_policy, reconcile_profile, Ctx};
use traps::{error_trap_catalogue, reconcile_trap_catalogue, trap_catalogue_secret_name};

/// `notaio lint` exit codes (ADR-0006, decision 6). 0 is success.
const EXIT_FINDINGS: u8 = 1;
const EXIT_INPUT: u8 = 2;

/// The longest a Kubernetes API response may stall before the request is given up (ADR-0050).
/// Above a watch's server-side timeout (290 s) and the watcher's 5 s idle margin, so an idle watch
/// is closed by the server or the watcher, never by this.
const API_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

fn main() -> ExitCode {
    // A bare `notaio` or a bad flag prints usage and exits 2, from clap.
    let cli = Cli::parse();
    match cli.command {
        Command::Controller => match run_controller() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("notaio controller: {e:#}");
                ExitCode::FAILURE
            }
        },
        Command::Lint(args) => run_lint(&args),
    }
}

/// What the health and metrics listener reads: the controller's own caches (ADR-0010).
struct Observer {
    leading: Arc<AtomicBool>,
    policies: Store<SandboxPolicy>,
    profiles: Store<SandboxProfile>,
    grants: Store<KnobGrant>,
    /// Only when audiences are on.
    audiences: Option<Store<SandboxAudience>>,
    /// Only when a trap catalogue is named.
    trap_catalogues: Option<Store<SandboxTrapCatalogue>>,
    counters: Counters,
    bundle_lifetime: SignedDuration,
    ready: AtomicBool,
}

impl Observed for Observer {
    fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn metrics(&self) -> String {
        self.counters
            .leader
            .set(i64::from(self.leading.load(Ordering::Acquire)));
        let audiences = self
            .audiences
            .as_ref()
            .map(Store::state)
            .unwrap_or_default();
        let trap_catalogues = self
            .trap_catalogues
            .as_ref()
            .map(Store::state)
            .unwrap_or_default();
        notaio::metrics::render(
            &self.counters,
            &Snapshot {
                policies: &self.policies.state(),
                profiles: &self.profiles.state(),
                grants: &self.grants.state(),
                audiences: &audiences,
                trap_catalogues: &trap_catalogues,
                now: Timestamp::now(),
                bundle_lifetime: self.bundle_lifetime,
            },
        )
    }
}

/// The bounds every watched kind meets. Every kind is a custom resource, so its dynamic type is `()`.
trait Watched:
    kube::Resource<DynamicType = ()>
    + Clone
    + serde::de::DeserializeOwned
    + std::fmt::Debug
    + Send
    + Sync
    + 'static
{
}

impl<K> Watched for K where
    K: kube::Resource<DynamicType = ()>
        + Clone
        + serde::de::DeserializeOwned
        + std::fmt::Debug
        + Send
        + Sync
        + 'static
{
}

/// A cache of every `K` `api` sees under `config`, and the watch that fills it. Watch errors are
/// retried with backoff; an object that does not decode is skipped and counted (ADR-0037).
fn cache<K: Watched>(
    api: Api<DynamicObject>,
    config: watcher::Config,
    kind: &'static str,
    counters: &Counters,
) -> (Store<K>, impl std::future::Future<Output = ()>) {
    let (store, writer) = reflector::store();
    let events = decode::watch(api, config, Some(store.clone()), counters.clone());
    let task = reflector::reflector(writer, events)
        .default_backoff()
        .touched_objects()
        .for_each(move |res| async move {
            if let Err(e) = res {
                tracing::warn!(error = %e, kind, "cache watch error");
            }
        });
    (store, task)
}

/// A controller for `K`, fed by a watch that decodes one object at a time (ADR-0037). The same as
/// `Controller::new`, which decodes a whole list page at once.
fn controller<K: Watched>(
    api: Api<DynamicObject>,
    config: watcher::Config,
    counters: &Counters,
) -> Controller<K> {
    let (store, writer) = reflector::store();
    let events = decode::watch(api, config, Some(store.clone()), counters.clone());
    Controller::for_stream(
        reflector::reflector(writer, events).applied_objects(),
        store,
    )
}

/// The objects of a related kind `K` that trigger reconciles, decoded one at a time (ADR-0037).
/// The same as what `Controller::watches` watches.
fn triggers<K: Watched>(
    api: Api<DynamicObject>,
    counters: &Counters,
) -> impl futures::Stream<Item = Result<K, watcher::Error>> + Send {
    decode::watch::<K>(api, watcher::Config::default(), None, counters.clone()).touched_objects()
}

/// Whether the cluster holds any `SandboxAudience`, read with one list of at most one item. A
/// cluster without the CRD holds none.
async fn audiences_exist(api: &Api<DynamicObject>) -> anyhow::Result<bool> {
    match api
        .list_metadata(&kube::api::ListParams::default().limit(1))
        .await
    {
        Ok(list) => Ok(!list.items.is_empty()),
        Err(kube::Error::Api(e)) if e.code == HTTP_NOT_FOUND => Ok(false),
        Err(e) => Err(anyhow::anyhow!("listing SandboxAudience objects: {e}")),
    }
}

/// The status of a list for a resource the API server does not serve.
const HTTP_NOT_FOUND: u16 = 404;

fn run_lint(args: &LintArgs) -> ExitCode {
    let now = args.now.unwrap_or_else(Timestamp::now);
    let approval_reference_prefixes =
        match notaio::cli::approval_reference_prefixes(&args.approval_reference_prefixes) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("notaio lint: --approval-reference-prefix: {e}");
                return ExitCode::from(EXIT_INPUT);
            }
        };
    let ceilings = Ceilings {
        approval_reference_prefixes,
        ..Ceilings::default()
    };
    let report = match notaio::lint::load(&args.paths).and_then(|sources| {
        notaio::lint::lint_sources_for(
            &sources,
            now,
            &ceilings,
            args.platform_audience_namespace.as_deref(),
        )
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("notaio lint: {}: {}", e.path.display(), e.message);
            return ExitCode::from(EXIT_INPUT);
        }
    };
    let out = match args.format {
        Format::Text => notaio::lint::render_text(&report),
        Format::Sarif => notaio::lint::render_sarif(&report),
    };
    print!("{out}");
    if report.has_errors() {
        return ExitCode::from(EXIT_FINDINGS);
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn run_controller() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if std::env::var(ENV_LOG_JSON).is_ok_and(|v| v == "1") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    // Before any TLS client is built, kube's included: one provider, post-quantum key exchange
    // first, or only (ADR-0031).
    let require_pq =
        notaio::cli::tls_require_pq(std::env::var(ENV_TLS_REQUIRE_PQ).ok().as_deref())?;
    notaio::tls::install(require_pq)?;
    if require_pq {
        tracing::info!(
            require_pq,
            "TLS: aws-lc-rs, post-quantum key exchange required (ADR-0031)"
        );
    } else {
        tracing::warn!(
            require_pq,
            "TLS: aws-lc-rs, X25519MLKEM768 preferred, classical fallback allowed by {ENV_TLS_REQUIRE_PQ}=false (ADR-0031)"
        );
    }

    let lifetime_secs =
        bundle_lifetime_seconds(std::env::var(ENV_BUNDLE_LIFETIME).ok().as_deref())?;
    if removed_bundle_schema(std::env::var(ENV_BUNDLE_SCHEMA).ok().as_deref())? {
        tracing::warn!(
            "{ENV_BUNDLE_SCHEMA}=v4 is set, but the setting was removed: notaio signs bundle \
             schema v4 only (ADR-0026); delete it"
        );
    }
    tracing::info!(
        schema = sandboxpolicy_bundle::SCHEMA,
        "bundle schema emitted (ADR-0026)"
    );
    let platform_namespace = audience_platform_namespace(
        std::env::var(ENV_AUDIENCE_PLATFORM_NAMESPACE)
            .ok()
            .as_deref(),
    )?;
    match &platform_namespace {
        Some(ns) => tracing::info!(platform_namespace = %ns, "audience definitions on (ADR-0020)"),
        None => tracing::warn!(
            "{ENV_AUDIENCE_PLATFORM_NAMESPACE} unset: SandboxAudience is not reconciled, and no \
             policy grant is checked against an audience definition (L027, L028, L014)"
        ),
    }
    let approval_reference_prefixes = notaio::cli::approval_reference_prefixes_from_env(
        std::env::var(notaio::cli::ENV_APPROVAL_REFERENCE_PREFIXES)
            .ok()
            .as_deref(),
    )?;
    if approval_reference_prefixes.is_empty() {
        tracing::info!(
            "approval references checked for their shape only: no allowed prefixes (ADR-0056)"
        );
    } else {
        tracing::info!(
            prefixes = %approval_reference_prefixes.join(","),
            "approval references must start with an allowed prefix (ADR-0056)"
        );
    }
    let trap_catalogue =
        notaio::cli::trap_catalogue_name(std::env::var(ENV_TRAP_CATALOGUE).ok().as_deref())?;
    let signer = signer::from_env()?;
    let counters = Counters::default();
    // The signer kind is a gauge, so a development signer left in place is visible to an alert,
    // not only to whoever reads the startup log (ADR-0051).
    counters.set_signer(signer.as_ref().map_or(SIGNER_NONE, |s| s.kind()));
    match &signer {
        Some(s) if s.kind() == SIGNER_DEVELOPMENT => tracing::warn!(
            signer = %s.describe(),
            "signing bundles with a DEVELOPMENT key read from disk: anyone who can read its Secret \
             can sign; for local experiments only, never production (ADR-0004)"
        ),
        Some(s) => tracing::info!(
            signer = %s.describe(),
            "signing bundles"
        ),
        None => tracing::warn!(
            "no signing key configured: policies are validated but no bundle is published"
        ),
    }

    // Two replicas with one identity would both lead, so there is no default (ADR-0011).
    let identity = std::env::var(ENV_POD_NAME).map_err(|_| {
        anyhow::anyhow!(
            "{ENV_POD_NAME} is required: it is this replica's identity in leader election"
        )
    })?;
    let namespace = std::env::var(ENV_NAMESPACE).unwrap_or_else(|_| DEFAULT_NAMESPACE.to_string());
    match &trap_catalogue {
        Some(name) => tracing::info!(
            catalogue = %name,
            %namespace,
            secret = %trap_catalogue_secret_name(name),
            "trap catalogue on: the one SandboxTrapCatalogue of this name in the controller's namespace is signed and published (ADR-0033)"
        ),
        None => {
            tracing::info!("{ENV_TRAP_CATALOGUE} unset: SandboxTrapCatalogue is not reconciled")
        }
    }

    let mut kube_config = kube::Config::infer().await?;
    // A client that does not check the API server's certificate is refused (ADR-0050).
    if let Some(warning) = notaio::tls::check_api_server(
        kube_config.accept_invalid_certs,
        kube_config.cluster_url.scheme_str(),
    )? {
        tracing::warn!("{warning}");
    }
    // Bound how long a response may stall, above the watches' own idle timeout, so a request that
    // never answers is given up (ADR-0050). The Lease's requests have their own, shorter bound.
    kube_config.read_timeout = Some(API_READ_TIMEOUT);
    kube_config.reset_reader_on_write = true;
    spawn_tls_probes(&kube_config, signer.clone());
    let client = Client::try_from(kube_config)?;
    // Every audience definition, cached for both controllers, only when audiences are on.
    let audiences_api = decode::api_all::<SandboxAudience>(client.clone());
    // Unset with audiences in the cluster is a dropped setting, not a choice (ADR-0020 decision 2,
    // amended): refuse to start rather than check every policy without its definitions.
    if platform_namespace.is_none() {
        notaio::cli::audience_catalog_check(None, audiences_exist(&audiences_api).await?)?;
    }
    counters
        .audience_catalog_enabled
        .set(i64::from(platform_namespace.is_some()));
    let audience_cache = platform_namespace.as_ref().map(|_| {
        cache::<SandboxAudience>(
            audiences_api.clone(),
            watcher::Config::default(),
            "audience",
            &counters,
        )
    });
    let audience_store = audience_cache.as_ref().map(|(store, _)| store.clone());
    let elector = Elector::new(client.clone(), &namespace, &identity);
    // Whether the admission policies are installed (ADR-0040): a report on every replica, never a
    // reason to stop. Read-only, two named objects each, rechecked for the life of the process.
    tokio::spawn(notaio::admission::run(client.clone(), counters.clone()));
    let reporter = Reporter {
        controller: "notaio".to_string(),
        instance: Some(identity.clone()),
    };
    // What notaio publishes is watched too, namespace by namespace, as it is published (ADR-0060).
    let (bundle_watch, wakes) = notaio::bundle_watch::BundleWatch::new(client.clone());
    let ctx = Arc::new(Ctx {
        bundle_watch,
        leading: elector.leading(),
        client: client.clone(),
        signer,
        ceilings: Ceilings {
            approval_reference_prefixes,
            ..Ceilings::default()
        },
        bundle_lifetime: SignedDuration::from_secs(lifetime_secs),
        counters: counters.clone(),
        recorder: Recorder::new(client.clone(), reporter),
        audiences: platform_namespace.clone().zip(audience_store.clone()),
    });

    // Bind before anything else, so a taken port fails the start rather than the first probe.
    let addr =
        std::env::var(ENV_HTTP_ADDR).unwrap_or_else(|_| notaio::http::DEFAULT_ADDR.to_string());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| anyhow::anyhow!("binding the health and metrics listener on {addr}: {e}"))?;

    // Every watch decodes one object at a time, so one object that does not decode is skipped and
    // counted instead of failing the list for every other (ADR-0037).
    let policies = decode::api_all::<SandboxPolicy>(client.clone());
    let profiles = decode::api_all::<SandboxProfile>(client.clone());
    let grants = decode::api_all::<KnobGrant>(client.clone());
    // The listener's own caches, one per kind, for readiness and the gauges. Not the
    // controllers' stores: a store's readiness wakes only one waiter, and the controller is
    // already waiting on its own, so a second waiter there could stall either of them.
    let (policy_cache, policy_cache_task) = cache(
        policies.clone(),
        watcher::Config::default(),
        "policy",
        &counters,
    );
    let (profile_cache, profile_cache_task) = cache(
        profiles.clone(),
        watcher::Config::default(),
        "profile",
        &counters,
    );
    let (grant_cache, grant_cache_task) = cache(
        grants.clone(),
        watcher::Config::default(),
        "grant",
        &counters,
    );
    let exposure_ceilings = decode::api_all::<ExposureCeiling>(client.clone());

    let mut policy_controller =
        controller::<SandboxPolicy>(policies.clone(), watcher::Config::default(), &counters);
    let store = policy_controller.store();
    // A policy's change re-evaluates the policies that include it and the ones it includes
    // (ADR-0023): their effective content, or their `includedBy`, may have moved. Deletions too.
    let include_store = store.clone();
    policy_controller = policy_controller.watches_stream(
        triggers::<SandboxPolicy>(policies, &counters),
        move |p| {
            let all = include_store.state();
            related(all.iter().map(|a| &**a), &p)
        },
    );
    if let Some(platform) = platform_namespace.clone() {
        // An audience change re-evaluates every policy that grants it (ADR-0020): in every
        // namespace for a platform audience, in its own namespace for a team audience.
        let store = store.clone();
        policy_controller = policy_controller.watches_stream(
            triggers::<SandboxAudience>(audiences_api.clone(), &counters),
            move |a| {
                let name = kube::ResourceExt::name_any(&a);
                let ns = kube::ResourceExt::namespace(&a).unwrap_or_default();
                let platform_audience = ns == platform;
                store
                    .state()
                    .into_iter()
                    .filter(|p| platform_audience || p.metadata.namespace.as_deref() == Some(&ns))
                    .filter(|p| p.spec.audiences.iter().any(|g| g.name == name))
                    .map(|p| ObjectRef::from_obj(&*p))
                    .collect::<Vec<_>>()
            },
        );
    }
    let policy_task = policy_controller
        // A profile change re-evaluates every policy that references it.
        .watches_stream(
            triggers::<SandboxProfile>(profiles.clone(), &counters),
            move |p| {
                let name = kube::ResourceExt::name_any(&p);
                store
                    .state()
                    .into_iter()
                    .filter(|pol| pol.spec.profile_ref == name)
                    .map(|pol| ObjectRef::from_obj(&*pol))
                    .collect::<Vec<_>>()
            },
        )
        // A grant change re-evaluates the policy it names.
        .watches_stream(triggers::<KnobGrant>(grants, &counters), |g: KnobGrant| {
            let ns = kube::ResourceExt::namespace(&g);
            let mut r = ObjectRef::<SandboxPolicy>::new(&g.spec.policy_ref);
            r.namespace = ns;
            Some(r)
        })
        // A ceiling change re-evaluates the policy with its name (ADR-0007).
        .watches_stream(
            triggers::<ExposureCeiling>(exposure_ceilings, &counters),
            |c: ExposureCeiling| {
                let mut r = ObjectRef::<SandboxPolicy>::new(&kube::ResourceExt::name_any(&c));
                r.namespace = kube::ResourceExt::namespace(&c);
                Some(r)
            },
        )
        // A published bundle changed or deleted wakes the policy it is for (ADR-0060).
        .reconcile_on(wakes.policies)
        .shutdown_on_signal()
        .run(reconcile_policy, error_policy, ctx.clone())
        .for_each(|res| async move {
            match res {
                Ok((obj, _)) => tracing::debug!(policy = %obj.name, "reconciled"),
                Err(e) if deserves_warning(&e) => {
                    tracing::warn!(error = %e, "policy controller error")
                }
                Err(e) => tracing::debug!(error = %e, "policy controller error"),
            }
        });

    // The audience controller (ADR-0020), only when audiences are on.
    let audience_task: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        match (platform_namespace.clone(), audience_store.clone()) {
            (Some(platform), Some(all)) => {
                let controller = controller::<SandboxAudience>(
                    audiences_api.clone(),
                    watcher::Config::default(),
                    &counters,
                );
                let own = controller.store();
                let actx = Arc::new(AudienceCtx {
                    ctx: ctx.clone(),
                    platform_namespace: platform,
                    audiences: all,
                });
                Box::pin(
                    controller
                        // A change to one audience can move a collision finding (L024, L025) on
                        // another: re-evaluate every audience that shares its name or an endpoint.
                        .watches_stream(
                            triggers::<SandboxAudience>(audiences_api.clone(), &counters),
                            move |a| colliding(&own, &a),
                        )
                        .reconcile_on(wakes.audiences)
                        .shutdown_on_signal()
                        .run(reconcile_audience, error_audience, actx)
                        .for_each(|res| async move {
                            match res {
                                Ok((obj, _)) => tracing::debug!(audience = %obj.name, "reconciled"),
                                Err(e) if deserves_warning(&e) => {
                                    tracing::warn!(error = %e, "audience controller error")
                                }
                                Err(e) => tracing::debug!(error = %e, "audience controller error"),
                            }
                        }),
                )
            }
            _ => Box::pin(futures::future::ready(())),
        };

    // The trap catalogue controller (ADR-0033), only when one is named: that object alone, in the
    // controller's own namespace. A catalogue anywhere else is never read.
    // The listener's own cache of it too, for the expiry gauge on every replica (ADR-0051).
    let trap_cache = trap_catalogue.as_deref().map(|name| {
        cache::<SandboxTrapCatalogue>(
            decode::api_namespaced::<SandboxTrapCatalogue>(client.clone(), &namespace),
            watcher::Config::default().fields(&format!("metadata.name={name}")),
            "trap catalogue",
            &counters,
        )
    });
    let trap_store = trap_cache.as_ref().map(|(store, _)| store.clone());
    let traps_task: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        match trap_catalogue.as_deref() {
            Some(name) => {
                let api =
                    decode::api_namespaced::<SandboxTrapCatalogue>(client.clone(), &namespace);
                let only = watcher::Config::default().fields(&format!("metadata.name={name}"));
                Box::pin(
                    controller::<SandboxTrapCatalogue>(api, only, &counters)
                        .shutdown_on_signal()
                        .run(reconcile_trap_catalogue, error_trap_catalogue, ctx.clone())
                        .for_each(|res| async move {
                            match res {
                                Ok((obj, _)) => {
                                    tracing::debug!(catalogue = %obj.name, "reconciled")
                                }
                                Err(e) if deserves_warning(&e) => {
                                    tracing::warn!(error = %e, "trap catalogue controller error")
                                }
                                Err(e) => {
                                    tracing::debug!(error = %e, "trap catalogue controller error")
                                }
                            }
                        }),
                )
            }
            None => Box::pin(futures::future::ready(())),
        };

    let profile_controller =
        controller::<SandboxProfile>(profiles, watcher::Config::default(), &counters);
    let observer = Arc::new(Observer {
        leading: elector.leading(),
        policies: policy_cache,
        profiles: profile_cache,
        grants: grant_cache,
        audiences: audience_store.clone(),
        trap_catalogues: trap_store,
        counters,
        bundle_lifetime: ctx.bundle_lifetime,
        ready: AtomicBool::new(false),
    });
    tokio::spawn({
        let o = observer.clone();
        async move {
            let synced = o.policies.wait_until_ready().await.is_ok()
                && o.profiles.wait_until_ready().await.is_ok()
                && o.grants.wait_until_ready().await.is_ok();
            if synced {
                o.ready.store(true, Ordering::Release);
                tracing::info!("every watch has its first list: ready");
            }
        }
    });
    tracing::info!(%addr, "serving /healthz, /readyz and /metrics");
    let server = tokio::spawn(notaio::http::serve(listener, observer));

    let profile_task = profile_controller
        .shutdown_on_signal()
        .run(reconcile_profile, error_policy, ctx)
        .for_each(|res| async move {
            match res {
                Err(e) if deserves_warning(&e) => {
                    tracing::warn!(error = %e, "profile controller error")
                }
                Err(e) => tracing::debug!(error = %e, "profile controller error"),
                Ok(_) => {}
            }
        });

    // Every replica keeps its caches and serves health and metrics.
    let audience_cache_task = async move {
        if let Some((_, task)) = audience_cache {
            task.await;
        }
    };
    let trap_cache_task = async move {
        if let Some((_, task)) = trap_cache {
            task.await;
        }
    };
    let caches = tokio::spawn(async move {
        futures::join!(
            policy_cache_task,
            profile_cache_task,
            grant_cache_task,
            audience_cache_task,
            trap_cache_task
        );
    });

    // Only the Lease holder reconciles, signs and publishes (ADR-0011). The controllers are lazy
    // streams: nothing watches or reconciles until they are polled below.
    tracing::info!(%identity, %namespace, "notaio started: contending for the Lease");
    let since = tokio::select! {
        at = elector.acquire() => at,
        () = shutdown_signal() => {
            server.abort();
            caches.abort();
            return Ok(());
        }
    };
    // From here the Lease is renewed while the leader waits for its caches and while it works: the
    // wait must never stop the renewals (ADR-0011 decision 3, ADR-0037).
    let lead = async {
        // A policy or an audience evaluated against a half-filled cache would see definitions
        // missing (L027) or collisions absent (L024, L025): wait for the first full list, bounded.
        // The only waiter.
        if let Some(store) = &audience_store {
            wait_for_cache(
                "SandboxAudience",
                store.wait_until_ready(),
                CACHE_FILL_TIMEOUT,
            )
            .await?;
        }
        futures::join!(policy_task, profile_task, audience_task, traps_task);
        Ok(())
    };
    // Losing the Lease ends the process; the pod restarts as a follower.
    let outcome = while_holding(elector.hold(since), lead).await;
    // A lost Lease is already someone else's. Otherwise (a clean shutdown, or a cache that never
    // filled) give it up, so the other replica takes over at once.
    if !matches!(outcome, Err(LeadError::Lost(_))) {
        elector.release().await;
    }
    server.abort();
    caches.abort();
    outcome.map_err(anyhow::Error::from)
}

/// The audiences in `store` that collide with `a` on its name or an endpoint (ADR-0020,
/// decision 6), `a` itself excluded.
fn colliding(
    store: &Store<SandboxAudience>,
    a: &SandboxAudience,
) -> Vec<ObjectRef<SandboxAudience>> {
    let key = |x: &SandboxAudience| {
        (
            kube::ResourceExt::namespace(x),
            kube::ResourceExt::name_any(x),
        )
    };
    let name = kube::ResourceExt::name_any(a);
    store
        .state()
        .into_iter()
        .filter(|o| key(o) != key(a))
        .filter(|o| {
            kube::ResourceExt::name_any(&**o) == name
                || o.spec
                    .definition
                    .endpoints
                    .iter()
                    .any(|e| a.spec.definition.endpoints.contains(e))
        })
        .map(|o| ObjectRef::from_obj(&*o))
        .collect()
}

/// SIGTERM or Ctrl-C, for a replica that is not leading. The controllers handle their own.
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => futures::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}

/// Log the TLS key exchange group the API server and OpenBao negotiate (ADR-0031, decision 2), in
/// the background: a probe only logs, and must not delay or stop the controller.
fn spawn_tls_probes(config: &kube::Config, signer: Option<signer::SharedSigner>) {
    let api = config.cluster_url.clone();
    let name = config.tls_server_name.clone();
    let roots = api_server_roots(config);
    tokio::spawn(async move {
        match roots {
            Some(roots) => {
                let result = notaio::tls::retry_probe(
                    notaio::tls::PROBE_ATTEMPTS,
                    notaio::tls::PROBE_FIRST_BACKOFF,
                    || {
                        notaio::tls::probe_uri(
                            &api,
                            name.as_deref(),
                            roots.clone(),
                            notaio::tls::current(),
                        )
                    },
                )
                .await;
                notaio::tls::report("kubernetes-api", &result);
            }
            None => tracing::debug!("no API server CA to probe the TLS key exchange with"),
        }
        if let Some(result) = match &signer {
            Some(s) => s.probe_tls().await,
            None => None,
        } {
            notaio::tls::report("openbao", &result);
        }
    });
}

/// The API server's CA from the kube configuration, when it has one and checks certificates.
fn api_server_roots(config: &kube::Config) -> Option<rustls::RootCertStore> {
    if config.accept_invalid_certs || config.cluster_url.scheme_str() != Some("https") {
        return None;
    }
    let mut roots = rustls::RootCertStore::empty();
    for der in config.root_cert.as_ref()? {
        roots
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .ok()?;
    }
    (!roots.is_empty()).then_some(roots)
}

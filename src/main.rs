#[cfg(all(target_env = "musl", not(target_os = "macos")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::net::SocketAddr;

use axum::{
    Router,
    http::{
        HeaderValue, Method,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    response::IntoResponse,
    routing::get,
};
use axum_login::AuthManagerLayerBuilder;
use dotenv::dotenv;
use redis::aio::MultiplexedConnection;
use sea_orm::{Database, DatabaseConnection};
use std::env;
use tower::ServiceBuilder;
use tower_http::cors::{Any, CorsLayer};
use tower_sessions::{
    Expiry, SessionManagerLayer,
    cookie::{SameSite, time::Duration},
};
use tower_sessions_redis_store::{
    RedisStore,
    fred::prelude::{ClientLike, Config, Pool, Server, ServerConfig},
};
use tracing_subscriber::{fmt::layer, layer::SubscriberExt, util::SubscriberInitExt};

mod argon_hasher;
mod constants;
mod entities;
mod login_system;
mod routes;

use login_system::AuthBackend;
use routes::classroom::classroom_router;
use routes::reservation::reservation_router;
use routes::user::user_router;

use crate::routes::department::department_router;

#[derive(Clone)]
struct AppState {
    db: DatabaseConnection,
    redis: MultiplexedConnection,
}

async fn root() -> impl IntoResponse {
    return "Hello World";
}

#[tokio::main]
async fn main() {
    dotenv().ok();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| format!("{}=debug", env!("CARGO_CRATE_NAME")).into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let password_hashing_secret =
        env::var("PASSWORD_HASHING_SECRET").expect("PASSWORD_HASHING_SECRET must be set");

    let argon2_config = argon_hasher::Argon2Config {
        iterations: 4,
        parallelism: 4,
        memory_cost: 512,
        secret_key: password_hashing_secret.into_bytes(),
    };

    argon_hasher::set_config(argon2_config);

    let redis_pool_config = Config {
        server: ServerConfig::Centralized {
            server: Server {
                host: env::var("REDIS_IP")
                    .unwrap_or_else(|_| "localhost".into())
                    .parse()
                    .unwrap(),
                port: env::var("REDIS_PORT")
                    .unwrap_or_else(|_| "6379".into())
                    .parse()
                    .unwrap(),
            },
        },
        ..Default::default()
    };
    let pool = Pool::new(redis_pool_config, None, None, None, 6).unwrap();
    let _ = pool.connect();
    pool.wait_for_connect().await.unwrap();

    let redis_client = redis::Client::open(format!(
        "redis://{}:{}",
        env::var("REDIS_IP").unwrap(),
        env::var("REDIS_PORT").unwrap()
    ))
    .unwrap();
    let redis_connection = redis_client
        .get_multiplexed_async_connection()
        .await
        .unwrap();

    let session_store = RedisStore::new(pool);
    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(false)
        .with_expiry(Expiry::OnInactivity(Duration::days(1)))
        .with_same_site(SameSite::Lax);

    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let db = Database::connect(&database_url).await.unwrap();

    let auth_backend = AuthBackend::new(db.clone(), redis_connection.clone());
    let auth_layer = AuthManagerLayerBuilder::new(auth_backend, session_layer).build();

    let app_state = AppState {
        db: db,
        redis: redis_connection,
    };

    let cors = CorsLayer::new()
        .allow_origin("http://localhost:3001".parse::<HeaderValue>().unwrap())
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([CONTENT_TYPE, AUTHORIZATION]);

    let app = Router::new()
        .route("/", get(root))
        .nest("/user", user_router())
        .nest("/classroom", classroom_router())
        .nest("/reservation", reservation_router())
        .nest("/department", department_router())
        .with_state(app_state)
        .layer(cors)
        .layer(ServiceBuilder::new().layer(auth_layer));

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    tracing::debug!("Listening on {addr}");

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

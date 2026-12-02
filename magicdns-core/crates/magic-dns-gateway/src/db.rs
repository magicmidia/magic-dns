//! Database access (docs/16 §8.2): `PostgreSQL` (default), `MySQL` or `SQLite`, chosen by the scheme of
//! `MAGICDNS_GATEWAY_DATABASE_URL`. Queries are written once with `$n` placeholders (bound in order, never
//! reused) and run on the concrete pool through [`on_db!`]; `PostgreSQL`-only features (COPY, LISTEN/NOTIFY,
//! `TimescaleDB`) go through [`Db::pg`].

use std::borrow::Cow;
use std::time::Duration;

use sqlx::types::Json;
use sqlx::{ColumnIndex, Decode, Row, Type};

#[derive(Debug, Clone)]
pub enum Db {
    Pg(sqlx::PgPool),
    My(sqlx::MySqlPool),
    Lite(sqlx::SqlitePool),
}

/// Runs `$body` with `$pool` bound to the concrete pool (`&PgPool`, `&MySqlPool` or `&SqlitePool`); every
/// arm must evaluate to the same type, so rows are decoded inside the body.
macro_rules! on_db {
    ($db:expr, $pool:ident => $body:expr) => {
        match $db {
            $crate::db::Db::Pg($pool) => $body,
            $crate::db::Db::My($pool) => $body,
            $crate::db::Db::Lite($pool) => $body,
        }
    };
}
pub(crate) use on_db;

impl Db {
    /// Lazy pool for `url` (`postgres://`, `mysql://` or `sqlite://`).
    ///
    /// # Errors
    /// Unknown scheme or an URL the driver rejects.
    pub fn connect(url: &str, max: u32) -> anyhow::Result<Self> {
        let scheme = url
            .split_once(':')
            .map_or("", |(s, _)| s)
            .to_ascii_lowercase();
        let timeout = Duration::from_secs(5);
        Ok(match scheme.as_str() {
            "postgres" | "postgresql" => Self::Pg(
                sqlx::postgres::PgPoolOptions::new()
                    .max_connections(max)
                    .acquire_timeout(timeout)
                    .connect_lazy(url)?,
            ),
            "mysql" => Self::My(
                sqlx::mysql::MySqlPoolOptions::new()
                    .max_connections(max)
                    .acquire_timeout(timeout)
                    .connect_lazy(url)?,
            ),
            "sqlite" => Self::Lite(
                sqlx::sqlite::SqlitePoolOptions::new()
                    .max_connections(max)
                    .acquire_timeout(timeout)
                    .connect_lazy(url)?,
            ),
            other => anyhow::bail!(
                "unsupported database scheme `{other}` (expected postgres://, mysql:// or sqlite://)"
            ),
        })
    }

    /// The PostgreSQL pool, when the gateway runs on PostgreSQL.
    #[must_use]
    pub fn pg(&self) -> Option<&sqlx::PgPool> {
        match self {
            Self::Pg(p) => Some(p),
            _ => None,
        }
    }

    /// `sql` with `$n` placeholders turned into `?` outside PostgreSQL.
    #[must_use]
    pub fn sql<'a>(&self, sql: &'a str) -> Cow<'a, str> {
        match self {
            Self::Pg(_) => Cow::Borrowed(sql),
            _ => Cow::Owned(placeholders(sql)),
        }
    }

    /// One SQL text per dialect (JSON paths, casts).
    #[must_use]
    pub fn pick<'a>(&self, pg: &'a str, mysql: &'a str, sqlite: &'a str) -> &'a str {
        match self {
            Self::Pg(_) => pg,
            Self::My(_) => mysql,
            Self::Lite(_) => sqlite,
        }
    }
}

/// `$1`, `$2`… → `?` (MySQL and SQLite bind by position).
fn placeholders(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek().is_some_and(char::is_ascii_digit) {
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}

/// `$start, $start+1, …` for an `IN (…)` list of `n` values.
#[must_use]
pub fn in_list(start: usize, n: usize) -> String {
    (start..start + n)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Text column (`char`, `varchar`, `text`).
///
/// # Errors
/// Column missing or not text.
pub fn text<'r, R>(row: &'r R, i: usize) -> Result<Option<String>, sqlx::Error>
where
    R: Row,
    usize: ColumnIndex<R>,
    String: Decode<'r, R::Database> + Type<R::Database>,
{
    row.try_get::<Option<String>, _>(i)
}

/// Integer or boolean column of any width (MySQL `BIGINT`/`TINYINT`, SQLite `INTEGER`, PostgreSQL `int2..8`).
///
/// # Errors
/// Column missing or of another type.
pub fn int<'r, R>(row: &'r R, i: usize) -> Result<Option<i64>, sqlx::Error>
where
    R: Row,
    usize: ColumnIndex<R>,
    i64: Decode<'r, R::Database> + Type<R::Database>,
    i32: Decode<'r, R::Database> + Type<R::Database>,
    i16: Decode<'r, R::Database> + Type<R::Database>,
    bool: Decode<'r, R::Database> + Type<R::Database>,
{
    if let Ok(v) = row.try_get::<Option<i64>, _>(i) {
        return Ok(v);
    }
    if let Ok(v) = row.try_get::<Option<i32>, _>(i) {
        return Ok(v.map(i64::from));
    }
    if let Ok(v) = row.try_get::<Option<i16>, _>(i) {
        return Ok(v.map(i64::from));
    }
    row.try_get::<Option<bool>, _>(i).map(|v| v.map(i64::from))
}

/// JSON column (`jsonb`, MySQL `JSON`, SQLite text).
///
/// # Errors
/// Column missing or not JSON.
pub fn json<'r, R>(row: &'r R, i: usize) -> Result<Option<serde_json::Value>, sqlx::Error>
where
    R: Row,
    usize: ColumnIndex<R>,
    Json<serde_json::Value>: Decode<'r, R::Database> + Type<R::Database>,
    String: Decode<'r, R::Database> + Type<R::Database>,
{
    if let Ok(v) = row.try_get::<Option<Json<serde_json::Value>>, _>(i) {
        return Ok(v.map(|j| j.0));
    }
    row.try_get::<Option<String>, _>(i)?
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(|e| sqlx::Error::Decode(Box::new(e)))
}

/// The table/view or column does not exist (a Control Plane older than the contract).
#[must_use]
pub fn missing_relation(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(d) => {
            matches!(
                d.code().as_deref(),
                Some("42P01" | "42703" | "42S02" | "42S22" | "1146" | "1054")
            ) || d.message().contains("no such table")
                || d.message().contains("no such column")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_follow_the_dialect() {
        assert_eq!(
            placeholders("SELECT 1 WHERE a = $1 AND b IN ($2, $10) AND j = '$.x'"),
            "SELECT 1 WHERE a = ? AND b IN (?, ?) AND j = '$.x'"
        );
        assert_eq!(in_list(2, 3), "$2, $3, $4");
    }

    #[tokio::test]
    async fn sqlite_rows_decode_leniently() {
        let db = Db::connect("sqlite::memory:", 1).expect("db");
        let Db::Lite(pool) = &db else { unreachable!() };
        let row = sqlx::query("SELECT 'x', 5, 1 = 1, '{\"a\":[1]}'")
            .fetch_one(pool)
            .await
            .expect("row");
        assert_eq!(text(&row, 0).expect("text").as_deref(), Some("x"));
        assert_eq!(int(&row, 1).expect("int"), Some(5));
        assert_eq!(int(&row, 2).expect("bool"), Some(1));
        assert_eq!(
            json(&row, 3).expect("json"),
            Some(serde_json::json!({"a": [1]}))
        );
        let missing = sqlx::query("SELECT * FROM gw_v1_nope")
            .fetch_all(pool)
            .await;
        assert!(missing.is_err_and(|e| missing_relation(&e)));
    }
}

//! The two databases the store runs on: a SQLite file (the default) or a
//! PostgreSQL server. The store writes each query once, with `?` for a
//! value, and this module runs it on whichever database is open.
//!
//! Every column is text or a 64-bit integer on both, so a value read from
//! one database is the value read from the other.

use futures::TryStreamExt;
use sqlx::postgres::{PgPool, PgRow};
use sqlx::sqlite::{SqlitePool, SqliteRow};
use sqlx::{Decode, Postgres, Row as _, Sqlite, Type};

/// The open database.
#[derive(Clone)]
pub(crate) enum Pool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// A transaction on the open database. Dropped without [`Tx::commit`], it is
/// rolled back.
pub(crate) enum Tx {
    Sqlite(sqlx::Transaction<'static, Sqlite>),
    Postgres(sqlx::Transaction<'static, Postgres>),
}

impl Pool {
    pub(crate) fn is_postgres(&self) -> bool {
        matches!(self, Pool::Postgres(_))
    }

    pub(crate) async fn begin(&self) -> anyhow::Result<Tx> {
        Ok(match self {
            Pool::Sqlite(p) => Tx::Sqlite(p.begin().await?),
            Pool::Postgres(p) => Tx::Postgres(p.begin().await?),
        })
    }

    #[cfg(test)]
    pub(crate) async fn close(&self) {
        match self {
            Pool::Sqlite(p) => p.close().await,
            Pool::Postgres(p) => p.close().await,
        }
    }

    /// Run statements that take no values (several, separated by `;`).
    pub(crate) async fn run(&self, sql: &str) -> anyhow::Result<()> {
        match self {
            Pool::Sqlite(p) => sqlx::raw_sql(sql).execute(p).await.map(|_| ())?,
            Pool::Postgres(p) => sqlx::raw_sql(sql).execute(p).await.map(|_| ())?,
        }
        Ok(())
    }
}

impl Tx {
    pub(crate) async fn commit(self) -> anyhow::Result<()> {
        match self {
            Tx::Sqlite(t) => t.commit().await?,
            Tx::Postgres(t) => t.commit().await?,
        }
        Ok(())
    }
}

/// A value for a `?`.
#[derive(Debug, Clone)]
pub(crate) enum Arg {
    Text(String),
    Int(i64),
    /// No value, for a text column.
    NoText,
}

impl From<String> for Arg {
    fn from(v: String) -> Self {
        Arg::Text(v)
    }
}
impl From<&String> for Arg {
    fn from(v: &String) -> Self {
        Arg::Text(v.clone())
    }
}
impl From<&str> for Arg {
    fn from(v: &str) -> Self {
        Arg::Text(v.to_string())
    }
}
impl From<i64> for Arg {
    fn from(v: i64) -> Self {
        Arg::Int(v)
    }
}
impl From<bool> for Arg {
    fn from(v: bool) -> Self {
        Arg::Int(v as i64)
    }
}
impl From<Option<String>> for Arg {
    fn from(v: Option<String>) -> Self {
        v.map_or(Arg::NoText, Arg::Text)
    }
}
impl From<&Option<String>> for Arg {
    fn from(v: &Option<String>) -> Self {
        v.clone().into()
    }
}

/// One statement and its values.
pub(crate) struct Query {
    sql: String,
    args: Vec<Arg>,
}

/// A statement with `?` where a value goes.
pub(crate) fn query(sql: impl Into<String>) -> Query {
    Query {
        sql: sql.into(),
        args: Vec::new(),
    }
}

/// `?, ?, ?` becomes `$1, $2, $3`, as PostgreSQL writes it. No statement of
/// the store has a `?` inside a quoted string.
pub(crate) fn numbered(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0;
    for c in sql.chars() {
        if c == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// PostgreSQL text cannot hold a NUL character, and what a scan reads off a
/// network can (a binary service banner). It is stored as U+FFFD there.
fn postgres_text(s: String) -> String {
    if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s
    }
}

macro_rules! bound {
    ($sql:expr, $args:expr, $text:expr) => {{
        let mut q = sqlx::query($sql);
        for a in $args {
            q = match a {
                Arg::Text(s) => q.bind($text(s)),
                Arg::Int(i) => q.bind(i),
                Arg::NoText => q.bind(None::<String>),
            };
        }
        q
    }};
}

impl Query {
    pub(crate) fn bind(mut self, value: impl Into<Arg>) -> Self {
        self.args.push(value.into());
        self
    }

    /// Run it. Returns the number of rows it changed.
    pub(crate) async fn execute(self, pool: &Pool) -> anyhow::Result<u64> {
        Ok(match pool {
            Pool::Sqlite(p) => bound!(&self.sql, self.args, std::convert::identity)
                .execute(p)
                .await?
                .rows_affected(),
            Pool::Postgres(p) => {
                let sql = numbered(&self.sql);
                bound!(&sql, self.args, postgres_text)
                    .execute(p)
                    .await?
                    .rows_affected()
            }
        })
    }

    /// Run it inside a transaction. Returns the number of rows it changed.
    pub(crate) async fn execute_in(self, tx: &mut Tx) -> anyhow::Result<u64> {
        Ok(match tx {
            Tx::Sqlite(t) => bound!(&self.sql, self.args, std::convert::identity)
                .execute(&mut **t)
                .await?
                .rows_affected(),
            Tx::Postgres(t) => {
                let sql = numbered(&self.sql);
                bound!(&sql, self.args, postgres_text)
                    .execute(&mut **t)
                    .await?
                    .rows_affected()
            }
        })
    }

    pub(crate) async fn fetch_all(self, pool: &Pool) -> anyhow::Result<Vec<Row>> {
        Ok(match pool {
            Pool::Sqlite(p) => bound!(&self.sql, self.args, std::convert::identity)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(Row::Sqlite)
                .collect(),
            Pool::Postgres(p) => {
                let sql = numbered(&self.sql);
                bound!(&sql, self.args, postgres_text)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(Row::Postgres)
                    .collect()
            }
        })
    }

    pub(crate) async fn fetch_optional(self, pool: &Pool) -> anyhow::Result<Option<Row>> {
        Ok(match pool {
            Pool::Sqlite(p) => bound!(&self.sql, self.args, std::convert::identity)
                .fetch_optional(p)
                .await?
                .map(Row::Sqlite),
            Pool::Postgres(p) => {
                let sql = numbered(&self.sql);
                bound!(&sql, self.args, postgres_text)
                    .fetch_optional(p)
                    .await?
                    .map(Row::Postgres)
            }
        })
    }

    /// The one row of a statement that always has one (`SELECT COUNT(*)`).
    pub(crate) async fn fetch_one(self, pool: &Pool) -> anyhow::Result<Row> {
        self.fetch_optional(pool)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the database returned no row"))
    }

    /// Hand each row to `each` as it arrives, so a large answer is never
    /// held whole.
    pub(crate) async fn fetch_each(
        self,
        pool: &Pool,
        mut each: impl FnMut(Row) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        match pool {
            Pool::Sqlite(p) => {
                let mut rows = bound!(&self.sql, self.args, std::convert::identity).fetch(p);
                while let Some(r) = rows.try_next().await? {
                    each(Row::Sqlite(r))?;
                }
            }
            Pool::Postgres(p) => {
                let sql = numbered(&self.sql);
                let mut rows = bound!(&sql, self.args, postgres_text).fetch(p);
                while let Some(r) = rows.try_next().await? {
                    each(Row::Postgres(r))?;
                }
            }
        }
        Ok(())
    }
}

/// One row of an answer.
pub(crate) enum Row {
    Sqlite(SqliteRow),
    Postgres(PgRow),
}

impl Row {
    /// The value of a column. Panics when the column is missing or of
    /// another type, which is a mistake in the store, not in the data.
    pub(crate) fn get<T, I>(&self, column: I) -> T
    where
        I: AsRef<str>,
        T: for<'r> Decode<'r, Sqlite>
            + Type<Sqlite>
            + for<'r> Decode<'r, Postgres>
            + Type<Postgres>,
    {
        match self {
            Row::Sqlite(r) => r.get(column.as_ref()),
            Row::Postgres(r) => r.get(column.as_ref()),
        }
    }

    pub(crate) fn try_get<T, I>(&self, column: I) -> anyhow::Result<T>
    where
        I: AsRef<str>,
        T: for<'r> Decode<'r, Sqlite>
            + Type<Sqlite>
            + for<'r> Decode<'r, Postgres>
            + Type<Postgres>,
    {
        Ok(match self {
            Row::Sqlite(r) => r.try_get(column.as_ref())?,
            Row::Postgres(r) => r.try_get(column.as_ref())?,
        })
    }

    /// The first column, for a statement that selects one value.
    pub(crate) fn first<T>(&self) -> anyhow::Result<T>
    where
        T: for<'r> Decode<'r, Sqlite>
            + Type<Sqlite>
            + for<'r> Decode<'r, Postgres>
            + Type<Postgres>,
    {
        Ok(match self {
            Row::Sqlite(r) => r.try_get(0)?,
            Row::Postgres(r) => r.try_get(0)?,
        })
    }
}

/// `(?,?,?),(?,?,?)`: the `VALUES` of an insert of `rows` rows.
pub(crate) fn values(columns: usize, rows: usize) -> String {
    let one = format!("({})", vec!["?"; columns].join(","));
    vec![one; rows].join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_numbered_in_order() {
        assert_eq!(
            numbered("UPDATE t SET a=?, b=? WHERE c IN (?,?)"),
            "UPDATE t SET a=$1, b=$2 WHERE c IN ($3,$4)"
        );
        assert_eq!(numbered("SELECT 1"), "SELECT 1");
        assert_eq!(values(2, 3), "(?,?),(?,?),(?,?)");
    }

    #[test]
    fn a_nul_character_is_replaced_for_postgres_only() {
        assert_eq!(postgres_text("a\0b".into()), "a\u{FFFD}b");
        assert_eq!(postgres_text("plain".into()), "plain");
    }
}

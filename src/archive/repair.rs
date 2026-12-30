use super::*;
/// Exact physical identity. A successful repair does not change the inventory.
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Repair {
    pub case_id: Uuid,
    pub scope_id: Uuid,
    pub cut: i64,
    pub blob: Blob,
}
impl Repair {
    async fn audit(&self, db: &mut PgConnection, outcome: &str) -> Result<usize> {
        let size: i32 = sqlx::query_scalar("SELECT bpim.repair($1,$2,$3,$4,$5,$6)")
            .bind(self.case_id.to_string())
            .bind(self.scope_id.to_string())
            .bind(&self.blob.digest)
            .bind(self.cut)
            .bind(random_id())
            .bind(outcome)
            .fetch_one(db)
            .await?;
        usize::try_from(size).map_err(|_| Error::Invalid)
    }
    /// Commit a sanitized intent before touching bytes. Recheck identity and
    /// sequence under the same row lock held through installation and readback.
    pub async fn restore_blob(&self, url: &str, root: &Path, backup: &Path) -> Result<()> {
        flag(is_digest(&self.blob.digest) && self.blob.length <= MAX_BLOB && self.cut >= 0)?;
        let mut db = PgConnection::connect_with(&database_options(url)?).await?;
        check_role(&mut db, Some("bpim_storage")).await?;
        self.audit(&mut db, "started").await?;
        let mut tx = db.begin().await?;
        let expected = self.audit(&mut tx, "locked").await?;
        let result = (|| {
            guard(expected == self.blob.length)?;
            let source = files::read_private(backup, MAX_BLOB)?;
            guard(Blob::of(&source) == self.blob)?;
            let dir = Dir::open(root, true)?.child("blobs", false, true)?.child(
                &self.scope_id.to_string(),
                true,
                true,
            )?;
            let name = &self.blob.digest;
            if dir
                .read(name, expected, true)
                .is_ok_and(|bytes| bytes == source)
            {
                return Ok("intact");
            }
            dir.put(name, &source, true, true)?;
            guard(dir.read(name, expected, true)? == source)?;
            Ok("restored")
        })();
        self.audit(&mut tx, result.as_ref().copied().unwrap_or("refused"))
            .await?;
        tx.commit().await?;
        result.map(|_| ())
    }
}

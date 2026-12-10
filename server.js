require("dotenv").config();
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  console.error("Missing DATABASE_URL environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === "disable" ? false : { rejectUnauthorized: false },
});

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const VALID_OPS = new Set(["Pending", "Approved", "Not Approved", "Reject"]);
const VALID_AUDIT = new Set(["Pending", "Approved", "Not Approved"]);
const VALID_TYPES = new Set(["MAIN", "BACKUP"]);

function getManilaDateOnly() {
  return new Date().toLocaleDateString("en-CA", { timeZone: "Asia/Manila" });
}

function addDaysManila(dateStr, deltaDays) {
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + deltaDays));
  return dt.toISOString().slice(0, 10);
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS job_orders (
      id SERIAL PRIMARY KEY,
      delivery_date DATE NOT NULL DEFAULT CURRENT_DATE,
      form_type VARCHAR(16) NOT NULL CHECK (form_type IN ('MAIN', 'BACKUP')),
      jo_number VARCHAR(64) NOT NULL,
      grocery_name VARCHAR(160) NOT NULL,
      number_of_drops INTEGER NOT NULL CHECK (number_of_drops >= 1),
      rider_name VARCHAR(160) NOT NULL,
      primary_rider_name VARCHAR(160),
      secondary_rider_name VARCHAR(160),
      ops_approval_status VARCHAR(32) NOT NULL DEFAULT 'Pending',
      audit_approval VARCHAR(32),
      ops_approver VARCHAR(120),
      remarks TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_job_orders_date ON job_orders(delivery_date);
    CREATE INDEX IF NOT EXISTS idx_job_orders_jo_date ON job_orders(jo_number, delivery_date);
    CREATE INDEX IF NOT EXISTS idx_job_orders_approver ON job_orders(ops_approver);
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS shared_links (
      id SERIAL PRIMARY KEY,
      token VARCHAR(128) UNIQUE NOT NULL,
      coworker_name VARCHAR(160) NOT NULL,
      permissions JSONB NOT NULL,
      scope_approver VARCHAR(120),
      scope_grocery VARCHAR(160),
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      expires_at TIMESTAMPTZ,
      last_used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS jo_audit_logs (
      id SERIAL PRIMARY KEY,
      job_order_id INTEGER,
      jo_number VARCHAR(64),
      action VARCHAR(32) NOT NULL,
      actor_name VARCHAR(160) NOT NULL DEFAULT 'Owner',
      changes JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

function normalizePermissions(raw = {}) {
  return {
    can_dashboard: Boolean(raw.can_dashboard),
    can_main_jo: Boolean(raw.can_main_jo),
    can_backup_jo: Boolean(raw.can_backup_jo),
    can_edit: Boolean(raw.can_edit),
    can_delete: Boolean(raw.can_delete),
    can_export: Boolean(raw.can_export),
  };
}

async function resolveSession(req) {
  const rawToken =
    req.headers["x-share-token"] ||
    (typeof req.query.share === "string" ? req.query.share : "");
  const token = String(rawToken || "").trim();

  if (!token) {
    return {
      isShared: false,
      actorName: "Owner",
      scopeApprover: "",
      scopeGrocery: "",
      permissions: {
        can_dashboard: true,
        can_main_jo: true,
        can_backup_jo: true,
        can_edit: true,
        can_delete: true,
        can_export: true,
      },
    };
  }

  const { rows } = await pool.query(
    `SELECT token, coworker_name, permissions, scope_approver, scope_grocery, is_active, expires_at
     FROM shared_links
     WHERE token = $1
     LIMIT 1`,
    [token]
  );

  if (!rows.length) {
    return { error: "Invalid shared access link.", status: 403 };
  }

  const row = rows[0];
  if (!row.is_active) {
    return { error: "This shared access link has been revoked.", status: 403 };
  }
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) {
    return { error: "This shared access link has expired.", status: 403 };
  }

  pool
    .query("UPDATE shared_links SET last_used_at = NOW() WHERE token = $1", [token])
    .catch(() => {});

  return {
    isShared: true,
    token: row.token,
    actorName: row.coworker_name || "Coworker",
    scopeApprover: row.scope_approver || "",
    scopeGrocery: row.scope_grocery || "",
    permissions: normalizePermissions(row.permissions),
  };
}

function requireOwner(req, res, next) {
  if (req.session?.isShared) {
    return res.status(403).json({ error: "Owner access required." });
  }
  return next();
}

function requirePerm(permKey) {
  return (req, res, next) => {
    if (!req.session?.permissions?.[permKey]) {
      return res.status(403).json({ error: `Permission denied: ${permKey}` });
    }
    return next();
  };
}

async function writeAuditLog({ jobOrderId = null, joNumber = "", action, actorName = "Owner", changes = null }) {
  try {
    await pool.query(
      `INSERT INTO jo_audit_logs (job_order_id, jo_number, action, actor_name, changes)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [jobOrderId, joNumber || null, action, actorName, changes ? JSON.stringify(changes) : null]
    );
  } catch (err) {
    console.error("Audit log error:", err.message);
  }
}

app.use("/api", async (req, res, next) => {
  try {
    const session = await resolveSession(req);
    if (session.error) {
      return res.status(session.status || 403).json({ error: session.error });
    }
    req.session = session;
    return next();
  } catch (err) {
    console.error("Session resolution error:", err);
    return res.status(500).json({ error: "Failed to verify session." });
  }
});

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/session", (req, res) => {
  res.json({
    isShared: req.session.isShared,
    actorName: req.session.actorName,
    scopeApprover: req.session.scopeApprover,
    scopeGrocery: req.session.scopeGrocery,
    permissions: req.session.permissions,
  });
});

app.get("/api/share-links", requireOwner, async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, token, coworker_name, permissions, scope_approver, scope_grocery, is_active, expires_at, last_used_at, created_at
       FROM shared_links
       ORDER BY created_at DESC
       LIMIT 50`
    );
    res.json({ links: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/share-links", requireOwner, async (req, res) => {
  try {
    const coworkerName = String(req.body.coworker_name || "").trim() || "Coworker";
    const perms = normalizePermissions(req.body.permissions || {});
    const scopeApprover = String(req.body.scope_approver || "").trim() || null;
    const scopeGrocery = String(req.body.scope_grocery || "").trim() || null;
    const expiresHours = Number(req.body.expires_hours || 0);

    if (!perms.can_dashboard && !perms.can_main_jo && !perms.can_backup_jo) {
      return res.status(400).json({ error: "Select at least one page (Dashboard, Main Rider JO, or Backup Rider JO)." });
    }

    const token = crypto.randomBytes(18).toString("base64url");
    const expiresAt =
      Number.isFinite(expiresHours) && expiresHours > 0
        ? new Date(Date.now() + expiresHours * 3600 * 1000).toISOString()
        : null;

    const { rows } = await pool.query(
      `INSERT INTO shared_links (token, coworker_name, permissions, scope_approver, scope_grocery, expires_at)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6)
       RETURNING id, token, coworker_name, permissions, scope_approver, scope_grocery, is_active, expires_at, last_used_at, created_at`,
      [token, coworkerName, JSON.stringify(perms), scopeApprover, scopeGrocery, expiresAt]
    );

    res.status(201).json({ link: rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch("/api/share-links/:id/revoke", requireOwner, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { rows } = await pool.query(
      `UPDATE shared_links SET is_active = FALSE WHERE id = $1 RETURNING id, coworker_name, is_active`,
      [id]
    );
    if (!rows.length) return res.status(404).json({ error: "Share link not found." });
    res.json({ link: rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/audit-logs", requirePerm("can_dashboard"), async (req, res) => {
  try {
    const limit = Math.min(Math.max(Number(req.query.limit || 25), 1), 100);
    const { rows } = await pool.query(
      `SELECT id, job_order_id, jo_number, action, actor_name, changes, created_at
       FROM jo_audit_logs
       ORDER BY created_at DESC, id DESC
       LIMIT $1`,
      [limit]
    );
    res.json({ logs: rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/dashboard", requirePerm("can_dashboard"), async (req, res) => {
  try {
    const range = String(req.query.range || "today");
    const todayManila = getManilaDateOnly();
    const where = [];
    const params = [];

    if (range === "today") {
      params.push(todayManila);
      where.push(`delivery_date = $${params.length}`);
    } else if (range === "week") {
      params.push(addDaysManila(todayManila, -7));
      where.push(`delivery_date >= $${params.length}`);
    } else if (range === "month") {
      params.push(addDaysManila(todayManila, -30));
      where.push(`delivery_date >= $${params.length}`);
    } else if (range === "custom" && req.query.date) {
      params.push(String(req.query.date).slice(0, 10));
      where.push(`delivery_date = $${params.length}`);
    }

    if (req.session.scopeApprover) {
      params.push(req.session.scopeApprover.toLowerCase());
      where.push(`LOWER(COALESCE(ops_approver, '')) = $${params.length}`);
    }

    if (req.session.scopeGrocery) {
      params.push(`%${req.session.scopeGrocery.toLowerCase()}%`);
      where.push(`LOWER(grocery_name) LIKE $${params.length}`);
    }

    const sqlWhere = where.length ? `WHERE ${where.join(" AND ")}` : "";
    const { rows } = await pool.query(
      `SELECT *
       FROM job_orders
       ${sqlWhere}
       ORDER BY delivery_date DESC, id DESC`,
      params
    );

    res.json({ records: rows });
  } catch (err) {
    console.error("Dashboard query error:", err);
    res.status(500).json({ error: "Failed to load dashboard records." });
  }
});

app.post("/api/job-orders", async (req, res) => {
  try {
    const formType = String(req.body.form_type || "MAIN").toUpperCase();
    if (!VALID_TYPES.has(formType)) {
      return res.status(400).json({ error: "Invalid form type." });
    }

    if (formType === "MAIN" && !req.session.permissions.can_main_jo) {
      return res.status(403).json({ error: "Main Rider JO permission is disabled for your link." });
    }
    if (formType === "BACKUP" && !req.session.permissions.can_backup_jo) {
      return res.status(403).json({ error: "Backup Rider JO permission is disabled for your link." });
    }

    const deliveryDate = String(req.body.delivery_date || getManilaDateOnly()).slice(0, 10);
    const joNumber = String(req.body.jo_number || "").trim().toUpperCase();
    const groceryName = String(req.body.grocery_name || "").trim();
    const drops = Number(req.body.number_of_drops);
    const riderName = String(req.body.rider_name || "").trim();
    const primaryRider = req.body.primary_rider_name ? String(req.body.primary_rider_name).trim() : null;
    const secondaryRider = req.body.secondary_rider_name ? String(req.body.secondary_rider_name).trim() : null;
    const opsApproval = String(req.body.ops_approval || "Pending").trim();
    const auditVerification = req.body.audit_verification ? String(req.body.audit_verification).trim() : null;
    const approverName = req.body.approver_name ? String(req.body.approver_name).trim() : null;
    const remarks = req.body.remarks ? String(req.body.remarks).trim() : null;

    if (!joNumber || !groceryName || !Number.isInteger(drops) || drops < 1 || !riderName) {
      return res.status(400).json({ error: "Please complete all required job order fields." });
    }
    if (!VALID_OPS.has(opsApproval)) {
      return res.status(400).json({ error: "Invalid Ops Approval status." });
    }
    if (formType === "MAIN" && auditVerification && !VALID_AUDIT.has(auditVerification)) {
      return res.status(400).json({ error: "Invalid Audit Verification status." });
    }
    if (formType === "BACKUP" && !secondaryRider) {
      return res.status(400).json({ error: "Secondary Rider Name is required for Backup Rider JO." });
    }

    const { rows } = await pool.query(
      `INSERT INTO job_orders (
         delivery_date, form_type, jo_number, grocery_name, number_of_drops,
         rider_name, primary_rider_name, secondary_rider_name,
         ops_approval_status, audit_approval, ops_approver, remarks
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       RETURNING *`,
      [
        deliveryDate, formType, joNumber, groceryName, drops,
        riderName, primaryRider, secondaryRider,
        opsApproval, auditVerification, approverName, remarks,
      ]
    );

    const created = rows[0];
    await writeAuditLog({
      jobOrderId: created.id,
      joNumber: created.jo_number,
      action: "CREATE",
      actorName: req.session.actorName,
      changes: {
        type: created.form_type,
        grocery: created.grocery_name,
        drops: created.number_of_drops,
        ops_approval: created.ops_approval_status,
        approver: created.ops_approver,
      },
    });

    res.status(201).json({ record: created });
  } catch (err) {
    console.error("Create JO error:", err);
    res.status(500).json({ error: "Failed to create job order." });
  }
});

app.patch("/api/job-orders/:id", requirePerm("can_edit"), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const existingRes = await pool.query("SELECT * FROM job_orders WHERE id = $1", [id]);
    if (!existingRes.rows.length) {
      return res.status(404).json({ error: "Record not found." });
    }
    const prev = existingRes.rows[0];

    const nextDate = req.body.delivery_date ? String(req.body.delivery_date).slice(0, 10) : String(prev.delivery_date).slice(0, 10);
    const nextJo = req.body.jo_number !== undefined ? String(req.body.jo_number).trim().toUpperCase() : prev.jo_number;
    const nextGrocery = req.body.grocery_name !== undefined ? String(req.body.grocery_name).trim() : prev.grocery_name;
    const nextDrops = req.body.number_of_drops !== undefined ? Number(req.body.number_of_drops) : Number(prev.number_of_drops);
    const nextRider = req.body.rider_name !== undefined ? String(req.body.rider_name).trim() : prev.rider_name;
    const nextSecRider =
      req.body.secondary_rider_name !== undefined
        ? (String(req.body.secondary_rider_name || "").trim() || null)
        : prev.secondary_rider_name;
    const nextOps = req.body.ops_approval_status !== undefined ? String(req.body.ops_approval_status).trim() : prev.ops_approval_status;
    const nextAudit =
      req.body.audit_approval !== undefined
        ? (String(req.body.audit_approval || "").trim() || null)
        : prev.audit_approval;
    const nextApprover =
      req.body.approver_name !== undefined
        ? (String(req.body.approver_name || "").trim() || null)
        : prev.ops_approver;
    const nextRemarks =
      req.body.remarks !== undefined
        ? (String(req.body.remarks || "").trim() || null)
        : prev.remarks;

    if (!nextJo || !nextGrocery || !Number.isInteger(nextDrops) || nextDrops < 1 || !nextRider) {
      return res.status(400).json({ error: "Invalid job order fields." });
    }
    if (!VALID_OPS.has(nextOps)) {
      return res.status(400).json({ error: "Invalid Ops Approval status." });
    }
    if (nextAudit && !VALID_AUDIT.has(nextAudit)) {
      return res.status(400).json({ error: "Invalid Audit status." });
    }

    const { rows } = await pool.query(
      `UPDATE job_orders
       SET delivery_date = $1,
           jo_number = $2,
           grocery_name = $3,
           number_of_drops = $4,
           rider_name = $5,
           secondary_rider_name = $6,
           ops_approval_status = $7,
           audit_approval = $8,
           ops_approver = $9,
           remarks = $10,
           updated_at = NOW()
       WHERE id = $11
       RETURNING *`,
      [
        nextDate, nextJo, nextGrocery, nextDrops,
        nextRider, nextSecRider, nextOps, nextAudit,
        nextApprover, nextRemarks, id,
      ]
    );

    const updated = rows[0];
    const diff = {};
    if (prev.ops_approval_status !== updated.ops_approval_status) {
      diff.ops_approval = `${prev.ops_approval_status} -> ${updated.ops_approval_status}`;
    }
    if ((prev.ops_approver || "") !== (updated.ops_approver || "")) {
      diff.approver = `${prev.ops_approver || "-"} -> ${updated.ops_approver || "-"}`;
    }
    if (Number(prev.number_of_drops) !== Number(updated.number_of_drops)) {
      diff.drops = `${prev.number_of_drops} -> ${updated.number_of_drops}`;
    }
    if (prev.jo_number !== updated.jo_number || prev.grocery_name !== updated.grocery_name || (prev.remarks || "") !== (updated.remarks || "")) {
      diff.fields = "updated";
    }

    await writeAuditLog({
      jobOrderId: updated.id,
      joNumber: updated.jo_number,
      action: "UPDATE",
      actorName: req.session.actorName,
      changes: Object.keys(diff).length ? diff : { note: "saved" },
    });

    res.json({ record: updated });
  } catch (err) {
    console.error("Update JO error:", err);
    res.status(500).json({ error: "Failed to update job order." });
  }
});

app.delete("/api/job-orders/:id", requirePerm("can_delete"), async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { rows } = await pool.query("DELETE FROM job_orders WHERE id = $1 RETURNING id, jo_number", [id]);
    if (!rows.length) {
      return res.status(404).json({ error: "Record not found." });
    }

    await writeAuditLog({
      jobOrderId: rows[0].id,
      joNumber: rows[0].jo_number,
      action: "DELETE",
      actorName: req.session.actorName,
      changes: { deleted: true },
    });

    res.json({ ok: true });
  } catch (err) {
    console.error("Delete JO error:", err);
    res.status(500).json({ error: "Failed to delete job order." });
  }
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Job Order Monitoring Hub running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Database initialization failed:", err);
    process.exit(1);
  });

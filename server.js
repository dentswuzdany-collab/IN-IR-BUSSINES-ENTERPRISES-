const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));

// DATABASE CONNECTION
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// ENVIRONMENT CONFIGURATION
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SECRET = process.env.SESSION_SECRET;

if (!process.env.DATABASE_URL || !ADMIN_PASSWORD || !SECRET) {
  throw new Error(
    "Set DATABASE_URL, ADMIN_PASSWORD and SESSION_SECRET in Render."
  );
}

// SIGN ADMIN SESSION
function sign(value) {
  return crypto
    .createHmac("sha256", SECRET)
    .update(value)
    .digest("hex");
}

// READ ADMIN SESSION
function getAdminSession(req) {
  const cookieHeader = req.headers.cookie || "";

  const cookie = cookieHeader
    .split(";")
    .map(item => item.trim())
    .find(item => item.startsWith("inair_admin="));

  if (!cookie) return null;

  const token = cookie.substring("inair_admin=".length);
  const parts = token.split(".");

  if (parts.length !== 2) return null;

  const expected = sign(parts[0]);
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return null;
  }

  try {
    const data = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    if (data.admin !== true || data.exp <= Date.now()) {
      return null;
    }

    return data;
  } catch {
    return null;
  }
}

// ADMIN ACCESS CONTROL
async function adminOnly(req, res, next) {
  try {
    const session = getAdminSession(req);

    if (!session) {
      return res.status(401).json({
        error: "Administrator login required."
      });
    }

    const result = await pool.query(
      "SELECT updated_at FROM admin_settings WHERE id=1"
    );

    const version = result.rowCount
      ? new Date(result.rows[0].updated_at).getTime()
      : 0;

    if (session.authVersion !== version) {
      return res.status(401).json({
        error: "Your session has expired. Please log in again."
      });
    }

    req.adminSession = session;
    next();

  } catch (error) {
    console.error("Admin authorization error:", error);

    res.status(500).json({
      error: "Unable to verify administrator access."
    });
  }
}

// RATE LIMITING
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 40,
  standardHeaders: true,
  legacyHeaders: false
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: true,
  legacyHeaders: false
});

// DATABASE SETUP
async function setup() {

  // EXISTING BUSINESS TABLES
  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name VARCHAR(150) NOT NULL,
      category VARCHAR(100),
      cost_price NUMERIC(14,2) NOT NULL,
      selling_price NUMERIC(14,2) NOT NULL,
      stock_quantity INTEGER NOT NULL DEFAULT 0,
      low_stock_level INTEGER NOT NULL DEFAULT 5,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sales (
      id BIGSERIAL PRIMARY KEY,
      product_id INTEGER REFERENCES products(id),
      product_name VARCHAR(150) NOT NULL,
      quantity INTEGER NOT NULL,
      unit_price NUMERIC(14,2) NOT NULL,
      unit_cost NUMERIC(14,2) NOT NULL,
      total_amount NUMERIC(14,2) NOT NULL,
      cost_total NUMERIC(14,2) NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS expenses (
      id BIGSERIAL PRIMARY KEY,
      description VARCHAR(160) NOT NULL,
      category VARCHAR(100),
      amount NUMERIC(14,2) NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  // ADMINISTRATOR AND ATTENDANCE TABLES
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_settings (
      id INTEGER PRIMARY KEY CHECK (id=1),
      password_hash TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS attendance (
      id BIGSERIAL PRIMARY KEY,
      full_name VARCHAR(160) NOT NULL,
      phone VARCHAR(40) NOT NULL,
      phone_normalized VARCHAR(20) NOT NULL,
      attendance_date DATE NOT NULL,
      check_in_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      CONSTRAINT attendance_one_checkin_per_phone_day
        UNIQUE (phone_normalized, attendance_date)
    );

    CREATE INDEX IF NOT EXISTS attendance_date_idx
      ON attendance (attendance_date DESC, check_in_at DESC);
  `);

  // CREATE ADMIN ACCOUNT ONLY IF IT DOES NOT ALREADY EXIST
  const adminRow = await pool.query(
    "SELECT id FROM admin_settings WHERE id=1"
  );

  if (!adminRow.rowCount) {
    const hash = await bcrypt.hash(ADMIN_PASSWORD, 12);

    await pool.query(
      `INSERT INTO admin_settings (id, password_hash)
       VALUES (1, $1)
       ON CONFLICT (id) DO NOTHING`,
      [hash]
    );
  }

  console.log("IN@IR database connected.");
}

// ADMIN LOGIN
app.post("/api/login", loginLimiter, async (req, res) => {
  try {
    if (
      typeof req.body.password !== "string" ||
      req.body.password.length > 200
    ) {
      return res.status(400).json({
        error: "Invalid password."
      });
    }

    const adminRow = await pool.query(
      "SELECT password_hash, updated_at FROM admin_settings WHERE id=1"
    );

    if (!adminRow.rowCount) {
      throw new Error("Administrator account is not configured.");
    }

    const valid = await bcrypt.compare(
      req.body.password,
      adminRow.rows[0].password_hash
    );

    if (!valid) {
      return res.status(401).json({
        error: "Incorrect password."
      });
    }

    const payload = Buffer.from(
      JSON.stringify({
        admin: true,
        authVersion: new Date(
          adminRow.rows[0].updated_at
        ).getTime(),
        exp: Date.now() + 8 * 60 * 60 * 1000
      })
    ).toString("base64url");

    const token = payload + "." + sign(payload);

    res.setHeader(
      "Set-Cookie",
      `inair_admin=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`
    );

    res.json({ success: true });

  } catch (error) {
    console.error("Login error:", error);

    res.status(500).json({
      error: "Login failed."
    });
  }
});

// CHANGE ADMINISTRATOR PASSWORD
app.post(
  "/api/admin/change-password",
  adminOnly,
  async (req, res) => {
    try {
      const {
        currentPassword,
        newPassword
      } = req.body || {};

      if (
        typeof currentPassword !== "string" ||
        typeof newPassword !== "string" ||
        newPassword.length < 10 ||
        newPassword.length > 200
      ) {
        return res.status(400).json({
          error: "New password must contain at least 10 characters."
        });
      }

      const row = await pool.query(
        "SELECT password_hash FROM admin_settings WHERE id=1"
      );

      const valid = row.rowCount &&
        await bcrypt.compare(
          currentPassword,
          row.rows[0].password_hash
        );

      if (!valid) {
        return res.status(401).json({
          error: "Current password is incorrect."
        });
      }

      const hash = await bcrypt.hash(newPassword, 12);

      await pool.query(
        `UPDATE admin_settings
         SET password_hash=$1, updated_at=NOW()
         WHERE id=1`,
        [hash]
      );

      res.setHeader(
        "Set-Cookie",
        "inair_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
      );

      res.json({
        success: true,
        message: "Password changed successfully. Log in again with your new password."
      });

    } catch (error) {
      console.error("Password change error:", error);

      res.status(500).json({
        error: "Unable to change administrator password."
      });
    }
  }
);

// ADMIN LOGOUT
app.post("/api/logout", (req, res) => {
  res.setHeader(
    "Set-Cookie",
    "inair_admin=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
  );

  res.json({ success: true });
});

// CHECK ADMIN SESSION
app.get("/api/session", (req, res) => {
  res.json({
    admin: !!getAdminSession(req)
  });
});

// PUBLIC PRODUCT LIST
app.get("/api/products", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        id,
        name,
        category,
        selling_price,
        stock_quantity
      FROM products
      ORDER BY name
    `);

    res.json(result.rows);

  } catch (error) {
    console.error("Products error:", error);

    res.status(500).json({
      error: "Unable to load products."
    });
  }
});

// ADMIN INVENTORY
app.get("/api/admin/products", adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM products ORDER BY name"
    );

    res.json(result.rows);

  } catch (error) {
    console.error("Inventory error:", error);

    res.status(500).json({
      error: "Unable to load inventory."
    });
  }
});

// ADD PRODUCT
app.post("/api/admin/products", adminOnly, async (req, res) => {
  try {
    const {
      name,
      category,
      cost_price,
      selling_price,
      stock_quantity,
      low_stock_level
    } = req.body;

    if (
      typeof name !== "string" ||
      !name.trim() ||
      name.length > 150 ||
      !Number.isFinite(Number(cost_price)) ||
      Number(cost_price) < 0 ||
      !Number.isFinite(Number(selling_price)) ||
      Number(selling_price) < 0 ||
      !Number.isInteger(Number(stock_quantity)) ||
      Number(stock_quantity) < 0 ||
      !Number.isInteger(Number(low_stock_level)) ||
      Number(low_stock_level) < 0
    ) {
      return res.status(400).json({
        error: "Check product information."
      });
    }

    const result = await pool.query(
      `INSERT INTO products
       (name, category, cost_price, selling_price,
        stock_quantity, low_stock_level)
       VALUES ($1,$2,$3,$4,$5,$6)
       RETURNING *`,
      [
        name.trim(),
        String(category || "").slice(0, 100),
        cost_price,
        selling_price,
        stock_quantity,
        low_stock_level
      ]
    );

    res.json(result.rows[0]);

  } catch (error) {
    console.error("Add product error:", error);

    res.status(500).json({
      error: "Unable to add product."
    });
  }
});

// EDIT PRODUCT
app.put("/api/admin/products/:id", adminOnly, async (req, res) => {
  try {
    const {
      name,
      category,
      cost_price,
      selling_price,
      stock_quantity,
      low_stock_level
    } = req.body;

    const id = Number(req.params.id);

    if (
      !Number.isInteger(id) ||
      id < 1 ||
      typeof name !== "string" ||
      !name.trim() ||
      name.length > 150 ||
      !Number.isFinite(Number(cost_price)) ||
      Number(cost_price) < 0 ||
      !Number.isFinite(Number(selling_price)) ||
      Number(selling_price) < 0 ||
      !Number.isInteger(Number(stock_quantity)) ||
      Number(stock_quantity) < 0 ||
      !Number.isInteger(Number(low_stock_level)) ||
      Number(low_stock_level) < 0
    ) {
      return res.status(400).json({
        error: "Invalid product information."
      });
    }

    const result = await pool.query(
      `UPDATE products
       SET name=$1,
           category=$2,
           cost_price=$3,
           selling_price=$4,
           stock_quantity=$5,
           low_stock_level=$6
       WHERE id=$7
       RETURNING *`,
      [
        name.trim(),
        String(category || "").slice(0, 100),
        cost_price,
        selling_price,
        stock_quantity,
        low_stock_level,
        id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Product not found."
      });
    }

    res.json(result.rows[0]);

  } catch (error) {
    console.error("Edit product error:", error);

    res.status(500).json({
      error: "Unable to update product."
    });
  }
});

// DELETE PRODUCT WITHOUT DELETING ITS SALES HISTORY
app.delete("/api/admin/products/:id", adminOnly, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid product ID."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const found = await client.query(
      "SELECT id FROM products WHERE id=$1 FOR UPDATE",
      [id]
    );

    if (!found.rowCount) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        error: "Product not found."
      });
    }

    await client.query(
      "UPDATE sales SET product_id=NULL WHERE product_id=$1",
      [id]
    );

    await client.query(
      "DELETE FROM products WHERE id=$1",
      [id]
    );

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Product deleted. Past sales remain in the history."
    });

  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});

    console.error("Delete product error:", error);

    res.status(500).json({
      error: "Unable to delete product."
    });

  } finally {
    client.release();
  }
});

// STAFF DAILY SELF-CHECK-IN
// Each staff member enters their own name and phone number.
// One phone number can check in only once per Kampala calendar day.
app.post("/api/attendance", limiter, async (req, res) => {
  try {
    const fullName =
      typeof req.body.full_name === "string"
        ? req.body.full_name.trim().replace(/\s+/g, " ")
        : "";

    const phoneInput =
      typeof req.body.phone === "string"
        ? req.body.phone.trim()
        : "";

    const phoneNormalized = phoneInput.replace(/[^0-9]/g, "");

    if (fullName.length < 2 || fullName.length > 160) {
      return res.status(400).json({
        error: "Enter your full name (at least 2 characters)."
      });
    }

    if (
      phoneNormalized.length < 7 ||
      phoneNormalized.length > 15
    ) {
      return res.status(400).json({
        error: "Enter a valid phone number with 7 to 15 digits."
      });
    }

    const result = await pool.query(
      `INSERT INTO attendance
       (full_name, phone, phone_normalized, attendance_date)
       VALUES (
         $1,
         $2,
         $3,
         (NOW() AT TIME ZONE 'Africa/Kampala')::date
       )
       ON CONFLICT (phone_normalized, attendance_date)
       DO NOTHING
       RETURNING id, full_name, phone, attendance_date, check_in_at`,
      [
        fullName,
        phoneInput,
        phoneNormalized
      ]
    );

    if (!result.rowCount) {
      return res.status(409).json({
        error: "Attendance has already been recorded for this phone number today."
      });
    }

    res.status(201).json({
      success: true,
      message: "Your attendance has been recorded successfully. Thank you.",
      attendance: result.rows[0]
    });

  } catch (error) {
    console.error("Staff attendance error:", error);

    res.status(500).json({
      error: "Unable to record attendance right now. Please try again."
    });
  }
});

// ADMIN VIEW OF STAFF ATTENDANCE
// The administrator can view records but cannot enrol staff or submit attendance for them.
app.get("/api/admin/attendance", adminOnly, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        id,
        full_name,
        phone,
        attendance_date,
        check_in_at
      FROM attendance
      ORDER BY attendance_date DESC, check_in_at DESC
      LIMIT 1000
    `);

    res.json(result.rows);

  } catch (error) {
    console.error("Attendance history error:", error);

    res.status(500).json({
      error: "Unable to load attendance records."
    });
  }
});

// RECORD SALE - STAFF SALES TRANSACTION
// Saves the sale, calculates profit and deducts stock.
// All database changes are protected by one transaction.

app.post("/api/sales", limiter, async (req, res) => {
  const productId = Number(req.body.product_id);
  const quantity = Number(req.body.quantity);

  if (
    !Number.isSafeInteger(productId) ||
    productId < 1 ||
    !Number.isSafeInteger(quantity) ||
    quantity < 1
  ) {
    return res.status(400).json({
      error: "Select a valid product and enter a valid quantity."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    // Lock product to prevent simultaneous sales
    const productResult = await client.query(
      `SELECT id, name, cost_price, selling_price, stock_quantity
       FROM products
       WHERE id = $1
       FOR UPDATE`,
      [productId]
    );

    if (!productResult.rowCount) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        error: "Selected product was not found."
      });
    }

    const product = productResult.rows[0];

    // Check available stock
    if (Number(product.stock_quantity) < quantity) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        error: `Insufficient stock. Available quantity: ${product.stock_quantity}.`
      });
    }

    const sellingPrice = Number(product.selling_price);
    const costPrice = Number(product.cost_price);

    const totalAmount = sellingPrice * quantity;
    const costTotal = costPrice * quantity;

    // Save sale record
    const saleResult = await client.query(
      `INSERT INTO sales (
        product_id,
        product_name,
        quantity,
        unit_price,
        unit_cost,
        total_amount,
        cost_total
      )
      VALUES ($1,$2,$3,$4,$5,$6,$7)
      RETURNING *`,
      [
        product.id,
        product.name,
        quantity,
        sellingPrice,
        costPrice,
        totalAmount,
        costTotal
      ]
    );

    // Deduct sold quantity from inventory
    await client.query(
      `UPDATE products
       SET stock_quantity = stock_quantity - $1
       WHERE id = $2`,
      [quantity, productId]
    );

    // Commit both operations
    await client.query("COMMIT");

    res.status(201).json({
      success: true,
      message: "Sale recorded successfully.",
      sale: saleResult.rows[0]
    });

  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});

    console.error("Record sale error:", error);

    res.status(500).json({
      error: "Unable to record sale. Please try again."
    });

  } finally {
    client.release();
  }
});


// DELETE SALE AND RESTORE ITS STOCK
// Both operations are inside one transaction.
// If either operation fails, neither is saved.
app.delete("/api/admin/sales/:id", adminOnly, async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid sale record ID."
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const saleResult = await client.query(
      `SELECT id, product_id, quantity
       FROM sales
       WHERE id=$1
       FOR UPDATE`,
      [id]
    );

    if (!saleResult.rowCount) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        error: "This sale record no longer exists. Refresh the sales list."
      });
    }

    const sale = saleResult.rows[0];

    if (sale.product_id !== null) {
      const stockResult = await client.query(
        `UPDATE products
         SET stock_quantity = stock_quantity + $1
         WHERE id = $2
         RETURNING id`,
        [
          Number(sale.quantity),
          sale.product_id
        ]
      );

      if (!stockResult.rowCount) {
        throw new Error(
          "The linked product was not found. The sale was not deleted so stock can be checked safely."
        );
      }
    }

    await client.query(
      "DELETE FROM sales WHERE id=$1",
      [id]
    );

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Sale deleted successfully and the sold quantity has been returned to stock."
    });

  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});

    console.error("Delete sale error:", error);

    res.status(500).json({
      error: error.message ||
        "Unable to delete this sale. No changes were saved."
    });

  } finally {
    client.release();
  }
});

// EDIT EXPENSE
app.put("/api/admin/expenses/:id", adminOnly, async (req, res) => {
  try {
    const id = Number(req.params.id);

    const {
      description,
      category,
      amount
    } = req.body || {};

    if (
      !Number.isInteger(id) ||
      id < 1 ||
      typeof description !== "string" ||
      !description.trim() ||
      !Number.isFinite(Number(amount)) ||
      Number(amount) <= 0
    ) {
      return res.status(400).json({
        error: "Invalid expense details."
      });
    }

    const result = await pool.query(
      `UPDATE expenses
       SET description=$1,
           category=$2,
           amount=$3
       WHERE id=$4
       RETURNING *`,
      [
        description.trim().slice(0, 160),
        String(category || "Other").slice(0, 100),
        Number(amount),
        id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Expense not found."
      });
    }

    res.json(result.rows[0]);

  } catch (error) {
    console.error("Edit expense error:", error);

    res.status(500).json({
      error: "Unable to update expense."
    });
  }
});

// DELETE EXPENSE
app.delete("/api/admin/expenses/:id", adminOnly, async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({
        error: "Invalid expense ID."
      });
    }

    const result = await pool.query(
      "DELETE FROM expenses WHERE id=$1",
      [id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "Expense not found."
      });
    }

    res.json({
      success: true,
      message: "Expense deleted."
    });

  } catch (error) {
    console.error("Delete expense error:", error);

    res.status(500).json({
      error: "Unable to delete expense."
    });
  }
});

// RECORD SALE
app.post("/api/expenses", limiter, async (req, res) => {
  try {
    const {
      description,
      category,
      amount
    } = req.body;

    const value = Number(amount);

    if (
      typeof description !== "string" ||
      !description.trim() ||
      description.length > 160 ||
      !Number.isFinite(value) ||
      value <= 0 ||
      value > 100000000000
    ) {
      return res.status(400).json({
        error: "Invalid expense details."
      });
    }

    await pool.query(
      `INSERT INTO expenses
       (description, category, amount)
       VALUES ($1,$2,$3)`,
      [
        description.trim(),
        String(category || "Other").slice(0, 100),
        value
      ]
    );

    res.json({
      success: true,
      message: "Expense recorded successfully."
    });

  } catch (error) {
    console.error("Expense error:", error);

    res.status(500).json({
      error: "Unable to record expense."
    });
  }
});

// ADMIN SALES HISTORY
app.get("/api/admin/sales", adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM sales ORDER BY created_at DESC"
    );

    res.json(result.rows);

  } catch (error) {
    console.error("Sales history error:", error);

    res.status(500).json({
      error: "Unable to load sales history."
    });
  }
});

// ADMIN EXPENSE HISTORY
app.get("/api/admin/expenses", adminOnly, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM expenses ORDER BY created_at DESC"
    );

    res.json(result.rows);

  } catch (error) {
    console.error("Expense history error:", error);

    res.status(500).json({
      error: "Unable to load expense history."
    });
  }
});

// ADMIN FINANCIAL SUMMARY
app.get("/api/admin/summary", adminOnly, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        COALESCE(
          (SELECT SUM(total_amount) FROM sales), 0
        ) AS revenue,

        COALESCE(
          (SELECT SUM(cost_total) FROM sales), 0
        ) AS cost,

        COALESCE(
          (SELECT SUM(amount) FROM expenses), 0
        ) AS expenses,

        COALESCE(
          (SELECT SUM(stock_quantity) FROM products), 0
        ) AS stock,

        (SELECT COUNT(*) FROM products) AS product_count,

        (SELECT COUNT(*) FROM sales) AS sales_count
    `);

    const data = result.rows[0];

    const gross =
      Number(data.revenue) - Number(data.cost);

    res.json({
      ...data,
      gross_profit: gross,
      net_profit: gross - Number(data.expenses)
    });

  } catch (error) {
    console.error("Financial summary error:", error);

    res.status(500).json({
      error: "Unable to load financial summary."
    });
  }
});

// WEBSITE FILES
app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

// START SERVER
const PORT = process.env.PORT || 3000;

setup()
  .then(() => {
    app.listen(PORT, () => {
      console.log("IN@IR BUSINESS ENTERPRISES is running.");
    });
  })
  .catch(error => {
    console.error("Server startup failed:", error);
    process.exit(1);
  });
const express = require("express");
const mysql = require("mysql2");
const cors = require("cors");
const session = require("express-session");
const bcrypt = require("bcrypt");

const app = express();

app.use(express.json());

app.use(
  cors({
    origin: "http://localhost:3000",
    credentials: true,
  })
);

// Session setup
app.use(
  session({
    secret: "mysessionsecret",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: false,
      maxAge: 1000 * 60 * 60, // 1 hour
      httpOnly: true,
      sameSite: 'lax'
    },
  })
);

// MySQL connection
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "",
  database: "fms",
});

db.connect((err) => {
  if (err) {
    console.log("Database connection error:", err);
  } else {
    console.log("✅ Database Connected");
  }
});

// ================= ROOT ROUTES =================
app.get("/", (req, res) => {
  res.json({
    message: "FMS Backend Server is Running!",
    version: "1.0.0",
    endpoints: {
      register: "POST /api/register",
      login: "POST /api/login",
      logout: "POST /api/logout",
      session: "GET /api/session",
      test: "GET /api/test"
    }
  });
});

app.get("/api/test", (req, res) => {
  res.json({
    success: true,
    message: "API is working!",
    timestamp: new Date().toISOString()
  });
});

// ================= REGISTER ROUTE =================
app.post("/api/register", async (req, res) => {
  const { username, password } = req.body;
  
  console.log("Registration attempt for:", username);

  // Validation
  if (!username || !password) {
    return res.status(400).json({
      success: false,
      message: "All fields are required",
    });
  }

  if (username.length < 3) {
    return res.status(400).json({
      success: false,
      message: "Username must be at least 3 characters",
    });
  }

  if (password.length < 4) {
    return res.status(400).json({
      success: false,
      message: "Password must be at least 4 characters",
    });
  }

  try {
    // Check if username exists
    const checkSql = "SELECT * FROM users WHERE username = ?";

    db.query(checkSql, [username], async (err, result) => {
      if (err) {
        console.log("Check user error:", err);
        return res.status(500).json({
          success: false,
          message: "Server error",
        });
      }

      if (result.length > 0) {
        return res.status(400).json({
          success: false,
          message: "Username already exists",
        });
      }

      // Hash password
      const hashedPassword = await bcrypt.hash(password, 10);

      // Insert user
      const insertSql = "INSERT INTO users(username, password) VALUES (?, ?)";

      db.query(insertSql, [username, hashedPassword], (err, result) => {
        if (err) {
          console.log("Insert user error:", err);
          return res.status(500).json({
            success: false,
            message: "Error creating account",
          });
        }

        console.log("User created successfully:", username);
        res.status(201).json({
          success: true,
          message: "Account created successfully",
        });
      });
    });
  } catch (error) {
    console.log("Registration error:", error);
    res.status(500).json({
      success: false,
      message: "Server error",
    });
  }
});

// ================= LOGIN ROUTE (FIXED WITH BCRYPT) =================
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  
  console.log("Login attempt for:", username);

  if (!username || !password) {
    return res.status(400).json({
      success: false,
      message: "Username and password are required",
    });
  }

  // Get user from database
  const sql = "SELECT * FROM users WHERE username = ?";
  
  db.query(sql, [username], async (err, result) => {
    if (err) {
      console.log("Login query error:", err);
      return res.status(500).json({
        success: false,
        message: "Server Error",
      });
    }

    if (result.length === 0) {
      return res.status(401).json({
        success: false,
        message: "Invalid Username or Password",
      });
    }

    const user = result[0];
    
    // Compare provided password with hashed password in database
    const isPasswordValid = await bcrypt.compare(password, user.password);
    
    if (!isPasswordValid) {
      return res.status(401).json({
        success: false,
        message: "Invalid Username or Password",
      });
    }

    // Store user in session (excluding password)
    req.session.user = {
      id: user.id,
      username: user.username
    };

    res.json({
      success: true,
      message: "Login Successful",
      user: {
        id: user.id,
        username: user.username
      },
    });
  });
});

// ================= LOGOUT ROUTE =================
app.post("/api/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({
        success: false,
        message: "Logout failed"
      });
    }
    res.json({
      success: true,
      message: "Logged out successfully",
    });
  });
});

// ================= SESSION CHECK ROUTE =================
app.get("/api/session", (req, res) => {
  if (req.session.user) {
    res.json({
      loggedIn: true,
      user: req.session.user
    });
  } else {
    res.json({
      loggedIn: false
    });
  }
});

// ================= START SERVER =================
const PORT = 5000;
app.listen(PORT, () => {
  console.log(`\n🚀 Server Running On Port ${PORT}`);
  console.log(`📍 http://localhost:${PORT}`);
  console.log(`\n📋 Available Endpoints:`);
  console.log(`   GET  http://localhost:${PORT}/ - Welcome page`);
  console.log(`   GET  http://localhost:${PORT}/api/test - Test endpoint`);
  console.log(`   POST http://localhost:${PORT}/api/register - Create account`);
  console.log(`   POST http://localhost:${PORT}/api/login - Login`);
  console.log(`   POST http://localhost:${PORT}/api/logout - Logout`);
  console.log(`   GET  http://localhost:${PORT}/api/session - Check session\n`);
});
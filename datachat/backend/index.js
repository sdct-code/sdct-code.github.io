
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { promisify } = require("util");
const { Client, GatewayIntentBits } = require("discord.js");
require("dotenv").config();

const app = express();
const scrypt = promisify(crypto.scrypt);

const DB_FILE = path.join(__dirname, "users.json");

if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify({ users: [] }, null, 2));
}

function readDB() {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function saveDB(data) {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

app.use(express.json());

app.use(cors({
    origin: process.env.FRONTEND_URL,
    credentials: true
}));

// Password hashing
async function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
    const hash = await scrypt(password, salt, 64);
    return {
        salt,
        hash: hash.toString("hex")
    };
}

async function verifyPassword(password, user) {
    const result = await hashPassword(password, user.salt);
    return crypto.timingSafeEqual(
        Buffer.from(result.hash, "hex"),
        Buffer.from(user.passwordHash, "hex")
    );
}

// Signed login cookie
function createSession(username) {
    const payload = Buffer.from(JSON.stringify({
        username,
        expires: Date.now() + 7 * 24 * 60 * 60 * 1000
    })).toString("base64url");

    const signature = crypto
        .createHmac("sha256", process.env.SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    return `${payload}.${signature}`;
}

function getSession(req) {
    const cookies = Object.fromEntries(
        (req.headers.cookie || "").split(";")
            .filter(Boolean)
            .map(item => {
                const index = item.indexOf("=");
                return [
                    item.slice(0, index).trim(),
                    decodeURIComponent(item.slice(index + 1).trim())
                ];
            })
    );

    const token = cookies.datachat_session;
    if (!token) return null;

    const [payload, signature] = token.split(".");
    if (!payload || !signature) return null;

    const expected = crypto
        .createHmac("sha256", process.env.SESSION_SECRET)
        .update(payload)
        .digest();

    let received;
    try {
        received = Buffer.from(signature, "base64url");
    } catch {
        return null;
    }

    if (received.length !== expected.length ||
        !crypto.timingSafeEqual(received, expected)) {
        return null;
    }

    try {
        const session = JSON.parse(
            Buffer.from(payload, "base64url").toString()
        );

        if (session.expires < Date.now()) return null;

        return session;
    } catch {
        return null;
    }
}

// Login endpoint
app.post("/api/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        if (
            typeof username !== "string" ||
            typeof password !== "string" ||
            !username.trim() ||
            !password
        ) {
            return res.status(400).json({
                error: "Enter your username and password."
            });
        }

        const db = readDB();

        const user = db.users.find(
            u => u.username.toLowerCase() === username.trim().toLowerCase()
        );

        if (!user || !(await verifyPassword(password, user))) {
            return res.status(401).json({
                error: "Invalid username or password."
            });
        }

        const token = createSession(user.username);

        res.cookie("datachat_session", token, {
            httpOnly: true,
            secure: true,
            sameSite: "none",
            maxAge: 7 * 24 * 60 * 60 * 1000,
            path: "/"
        });

        res.json({ success: true });
    } catch (error) {
        console.error("Login error:", error);
        res.status(500).json({ error: "Server error." });
    }
});

// Check current session
app.get("/api/me", (req, res) => {
    const session = getSession(req);

    if (!session) {
        return res.status(401).json({ authenticated: false });
    }

    res.json({
        authenticated: true,
        username: session.username
    });
});

// Logout
app.post("/api/logout", (req, res) => {
    res.clearCookie("datachat_session", {
        httpOnly: true,
        secure: true,
        sameSite: "none",
        path: "/"
    });

    res.json({ success: true });
});

// Discord bot
const bot = new Client({
    intents: [
        GatewayIntentBits.Guilds,
        GatewayIntentBits.GuildMessages,
        GatewayIntentBits.MessageContent
    ]
});

bot.on("messageCreate", async message => {
    if (message.author.bot) return;
    if (!message.content.startsWith("!create ")) return;

    // Only the configured Discord administrator can create accounts.
    if (message.author.id !== process.env.ADMIN_ID) {
        return message.reply("You aren't allowed to create accounts.");
    }

    const args = message.content.trim().split(/\s+/);

    if (args.length !== 3) {
        return message.reply("Usage: !create username password");
    }

    const username = args[1];
    const password = args[2];

    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
        return message.reply("Username must be 3–20 characters (letters, numbers and underscores).");
    }

    if (password.length < 10 || password.length > 128) {
        return message.reply("Password must be between 10 and 128 characters.");
    }

    const db = readDB();

    if (db.users.some(
        u => u.username.toLowerCase() === username.toLowerCase()
    )) {
        return message.reply("That username already exists.");
    }

    const { salt, hash } = await hashPassword(password);

    db.users.push({
        id: crypto.randomUUID(),
        username,
        salt,
        passwordHash: hash,
        createdAt: new Date().toISOString(),
        discordId: message.author.id
    });

    saveDB(db);

    return message.reply(`Account **${username}** created successfully.`);
});

bot.once("ready", () => {
    console.log(`Discord bot connected as ${bot.user.tag}`);
});

bot.login(process.env.DISCORD_TOKEN);

app.listen(process.env.PORT || 3000, () => {
    console.log("DataChat backend is running.");
});

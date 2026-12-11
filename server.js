require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
app.set("trust proxy", 1);
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const UPLOADS = path.join(ROOT, "uploads");
const DATA_FILE = path.join(ROOT, "data.json");

fs.mkdirSync(UPLOADS, { recursive: true });
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD ||
    process.env.ADMIN_PASSWORD.length < 12 || !process.env.SESSION_SECRET) {
  console.error("Please configure ADMIN_USERNAME, ADMIN_PASSWORD (12+ characters), and SESSION_SECRET in .env");
  process.exit(1);
}

function readTracks() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); }
  catch { return []; }
}
function saveTracks(tracks) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(tracks, null, 2));
}
const adminHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);

app.disable("x-powered-by");
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  name: "jy.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: false, maxAge: 2 * 60 * 60 * 1000 }
}));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8 });
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS),
  filename: (_req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase())
});
const audioAllowed = new Set([".mp3", ".wav", ".m4a", ".ogg", ".aac", ".flac"]);
const imageAllowed = new Set([".jpg", ".jpeg", ".png", ".webp", ".gif"]);
const upload = multer({
  storage,
  limits: { fileSize: 30 * 1024 * 1024, files: 2 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const ok = file.fieldname === "audio" ? audioAllowed.has(ext) :
      file.fieldname === "cover" ? imageAllowed.has(ext) : false;
    cb(ok ? null : new Error(file.fieldname === "cover" ?
      "Cover must be JPG, PNG, WEBP, or GIF." :
      "Audio files only (MP3, WAV, M4A, OGG, AAC, FLAC)."), ok);
  }
});
function adminOnly(req, res, next) {
  if (req.session && req.session.isAdmin) return next();
  return res.status(401).json({ error: "Please log in as admin." });
}

app.get("/api/tracks", (_req, res) => {
  res.json(readTracks().map(({ id, title, artist, originalName, createdAt, coverFilename }) =>
    ({ id, title, artist, originalName, createdAt,
      coverUrl: coverFilename ? "/cover/" + encodeURIComponent(id) : null })));
});
app.post("/api/login", loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const userOk = typeof username === "string" && username === process.env.ADMIN_USERNAME;
  const passOk = typeof password === "string" && bcrypt.compareSync(password, adminHash);
  if (!userOk || !passOk) return res.status(401).json({ error: "Incorrect username or password." });
  req.session.isAdmin = true;
  res.json({ ok: true });
});
app.get("/api/me", (req, res) => res.json({ isAdmin: !!(req.session && req.session.isAdmin) }));
app.post("/api/logout", (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.post("/api/tracks", adminOnly, upload.fields([{ name: "audio", maxCount: 1 }, { name: "cover", maxCount: 1 }]), (req, res) => {
  const audioFile = req.files && req.files.audio && req.files.audio[0];
  const coverFile = req.files && req.files.cover && req.files.cover[0];
  if (!audioFile) {
    if (coverFile) fs.unlinkSync(coverFile.path);
    return res.status(400).json({ error: "Choose an audio file." });
  }
  const title = String(req.body.title || "").trim();
  const artist = String(req.body.artist || "").trim();
  if (!title || !artist) {
    fs.unlinkSync(audioFile.path);
    if (coverFile) fs.unlinkSync(coverFile.path);
    return res.status(400).json({ error: "Title and artist are required." });
  }
  const tracks = readTracks();
  const track = {
    id: crypto.randomUUID(), title, artist,
    filename: audioFile.filename, originalName: audioFile.originalname,
    coverFilename: coverFile ? coverFile.filename : null,
    createdAt: new Date().toISOString()
  };
  tracks.unshift(track);
  saveTracks(tracks);
  res.status(201).json({ ok: true, track: { id: track.id, title, artist } });
});
app.delete("/api/tracks/:id", adminOnly, (req, res) => {
  const tracks = readTracks();
  const track = tracks.find(t => t.id === req.params.id);
  if (!track) return res.status(404).json({ error: "Track not found." });
  const file = path.join(UPLOADS, path.basename(track.filename));
  if (fs.existsSync(file)) fs.unlinkSync(file);
  if (track.coverFilename) {
    const coverFile = path.join(UPLOADS, path.basename(track.coverFilename));
    if (fs.existsSync(coverFile)) fs.unlinkSync(coverFile);
  }
  saveTracks(tracks.filter(t => t.id !== track.id));
  res.json({ ok: true });
});
app.get("/audio/:id", (req, res) => {
  const track = readTracks().find(t => t.id === req.params.id);
  if (!track) return res.sendStatus(404);
  const file = path.join(UPLOADS, path.basename(track.filename));
  if (!fs.existsSync(file)) return res.sendStatus(404);
  res.download(file, track.originalName);
});
app.get("/cover/:id", (req, res) => {
  const track = readTracks().find(t => t.id === req.params.id);
  if (!track || !track.coverFilename) return res.sendStatus(404);
  const file = path.join(UPLOADS, path.basename(track.coverFilename));
  if (!fs.existsSync(file)) return res.sendStatus(404);
  res.sendFile(file);
});
app.use(express.static(path.join(ROOT, "public")));
app.use((err, _req, res, _next) => res.status(400).json({ error: err.message || "Request failed" }));
app.listen(PORT, "0.0.0.0", () => console.log(`J-Y Music running on port ${PORT}`));
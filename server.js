const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb+srv://username:password@cluster.mongodb.net/eduportal', {
  useNewUrlParser: true,
  useUnifiedTopology: true
}).then(() => console.log('MongoDB connected'))
  .catch(err => console.log(err));

// User Schema
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String,
  savedNotes: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Note' }],
  savedPapers: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Paper' }],
  resultHistory: [{
    rollNumber: String,
    result: Object,
    date: { type: Date, default: Date.now }
  }]
});

const User = mongoose.model('User', userSchema);

// Note Schema (for future use, can be expanded)
const noteSchema = new mongoose.Schema({
  title: String,
  content: String,
  class: String,
  subject: String,
  url: String
});
const Note = mongoose.model('Note', noteSchema);

// Paper Schema
const paperSchema = new mongoose.Schema({
  board: String,
  class: String,
  year: String,
  subject: String,
  url: String
});
const Paper = mongoose.model('Paper', paperSchema);

// -------------------- AUTH ROUTES --------------------
// Register
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    // Check if user exists
    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ msg: 'User already exists' });
    
    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ name, email, password: hashed });
    await user.save();
    
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'secret', { expiresIn: '7d' });
    res.json({ token, user: { id: user._id, name, email } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ msg: 'Invalid credentials' });
    
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ msg: 'Invalid credentials' });
    
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || 'secret', { expiresIn: '7d' });
    res.json({ token, user: { id: user._id, name: user.name, email } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Middleware to verify token
const auth = (req, res, next) => {
  const token = req.header('x-auth-token');
  if (!token) return res.status(401).json({ msg: 'No token, authorization denied' });
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'secret');
    req.user = decoded.id;
    next();
  } catch (err) {
    res.status(401).json({ msg: 'Token is not valid' });
  }
};

// Get user profile
app.get('/api/profile', auth, async (req, res) => {
  const user = await User.findById(req.user).select('-password').populate('savedNotes savedPapers');
  res.json(user);
});

// -------------------- DATA ROUTES (Notes, Papers) --------------------
// Get all notes (public)
app.get('/api/notes', async (req, res) => {
  const notes = await Note.find();
  res.json(notes);
});

// Get all papers (public)
app.get('/api/papers', async (req, res) => {
  const papers = await Paper.find();
  res.json(papers);
});

// Save a note to user's collection
app.post('/api/save-note/:noteId', auth, async (req, res) => {
  const user = await User.findById(req.user);
  if (!user.savedNotes.includes(req.params.noteId)) {
    user.savedNotes.push(req.params.noteId);
    await user.save();
  }
  res.json({ msg: 'Note saved' });
});

// Save a paper to user's collection
app.post('/api/save-paper/:paperId', auth, async (req, res) => {
  const user = await User.findById(req.user);
  if (!user.savedPapers.includes(req.params.paperId)) {
    user.savedPapers.push(req.params.paperId);
    await user.save();
  }
  res.json({ msg: 'Paper saved' });
});

// Save result history
app.post('/api/save-result', auth, async (req, res) => {
  const { rollNumber, result } = req.body;
  const user = await User.findById(req.user);
  user.resultHistory.push({ rollNumber, result });
  await user.save();
  res.json({ msg: 'Result saved' });
});

// -------------------- START SERVER --------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
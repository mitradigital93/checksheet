CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS activities(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  time_label TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL CHECK(type IN ('check','count')),
  target INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_act_user ON activities(user_id);
CREATE TABLE IF NOT EXISTS entries(
  user_id INTEGER NOT NULL,
  activity_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  value INTEGER NOT NULL,
  PRIMARY KEY(activity_id,date)
);
CREATE INDEX IF NOT EXISTS idx_ent_user_date ON entries(user_id,date);

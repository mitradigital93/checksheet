-- Jalankan SETELAH schema.sql (baik instalasi baru maupun yang sudah berjalan). Cukup sekali.
ALTER TABLE activities ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
ALTER TABLE activities ADD COLUMN start_date TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN mark_missed INTEGER NOT NULL DEFAULT 0;
UPDATE activities SET start_date=COALESCE((SELECT MIN(date) FROM entries WHERE entries.activity_id=activities.id),'');
CREATE TABLE IF NOT EXISTS login_attempts(
  key TEXT PRIMARY KEY,
  fails INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0,
  last INTEGER NOT NULL
);

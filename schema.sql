CREATE TABLE events (
  seq INTEGER PRIMARY KEY,
  body TEXT NOT NULL,
  previous TEXT NOT NULL,
  digest TEXT NOT NULL
);
CREATE INDEX identifiers ON events(json_extract(body,'$.event_id'));
CREATE INDEX counters ON events(json_extract(body,'$.source_id'),
 json_extract(body,'$.source_epoch'),json_extract(body,'$.source_sequence'));
CREATE TABLE receipts (seq INTEGER PRIMARY KEY);

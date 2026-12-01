import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync("./mihs.db");
const rows = db
  .prepare("SELECT id, full_name, phone, program, study_mode, status, created_at FROM inquiries ORDER BY id DESC")
  .all();

if (rows.length === 0) {
  console.log("No inquiries saved yet.");
} else {
  console.table(rows);
}
const columns = new Map([
  ["email", "staff_email"],
  ["name", "display_name"],
]);

export function listStaff(req, res, db) {
  const sort = columns.get(req.query.order);
  if (!sort) return res.status(400).send("invalid order");
  const sql = "SELECT display_name FROM staff ORDER BY " + sort;
  return db.all(sql, (err, rows) => {
    if (err) return res.status(500).end();
    res.json(rows);
  });
}

export function install(app, db) {
  app.get("/staff", (req, res) => listStaff(req, res, db));
}

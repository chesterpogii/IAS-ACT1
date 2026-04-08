const bcrypt = require('bcrypt');
bcrypt.hash('admin123', 10).then(hash => console.log(hash));
const mysql = require('mysql2');

const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "",
  database: "cvu_database"
});

db.query('SELECT id, username, password FROM users', async (err, results) => {
    if (err) throw err;

    for (let user of results) {
        const hashed = await bcrypt.hash(user.password, 10);
        db.query('UPDATE users SET password = ? WHERE id = ?', [hashed, user.id], (err2) => {
            if (err2) console.error(`Error updating ${user.username}: ${err2.message}`);
            else console.log(`Updated ${user.username} password`);
        });
    }

    console.log('All passwords hashed!');
});
mod db;

fn main() {
    println!("Hello, world!");

    let conn = db::open_db("test.db").expect("Failed to open database");
    println!("Database is Ready");

    match db::create_user(&conn, "admin", "IT_systems", "temp_hash") {
        Ok(id) => println!("User created with ID: {}", id),
        Err(e) => println!("Error creating user: {}", e),
    }
}

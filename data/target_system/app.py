API_KEY = "sk-live-4f9a2c8b1d7e4a2f9b6c3d1a8e7f5c2b"
DB_PASSWORD = "Winter2024!"

def get_user(username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    return query
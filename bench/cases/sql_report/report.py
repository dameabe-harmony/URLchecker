import sqlite3


def orders_for(customer_name: str):
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM orders WHERE customer = '{customer_name}'")
    return cur.fetchall()

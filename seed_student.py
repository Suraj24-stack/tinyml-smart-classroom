import db

def main():
    db.init()
    con = db.connect()
    con.execute("INSERT OR IGNORE INTO classes(class_id, name, room, schedule) VALUES('BCT-3A', 'Computer Networks', 'Lab 2', '09:00-12:00')")
    con.execute("INSERT OR REPLACE INTO students(student_id, name, class_id, status) VALUES('ST-101', 'Suraj Khadka', 'BCT-3A', 'active')")
    con.execute("INSERT OR REPLACE INTO rfid_cards(rfid_uid, student_id, status) VALUES('E4A10B3F', 'ST-101', 'active')")
    con.commit()
    con.close()
    print("SUCCESS: Student Suraj Khadka (Card UID: E4A10B3F) enrolled in class BCT-3A.")

if __name__ == "__main__":
    main()

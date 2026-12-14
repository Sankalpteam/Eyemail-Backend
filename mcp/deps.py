"""What the tools are allowed to use.

The server fills this in at startup with the same database handles the mailbox uses, so a
tool never opens its own connection and never imports main (which would be a circle).
"""

fs_db = None      # Firestore client
rtdb = None       # Realtime Database reference root
user_node = None  # main.user_node
storage_state = None  # main.storage_state
send_mail_now = None  # main's Brevo send, for the send tool

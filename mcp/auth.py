"""Who is calling, and what they may do.

A token belongs to one person, is created only from inside their own mailbox, is stored
hashed so a database read cannot hand it out, and can be revoked from Settings.
"""

import hashlib
import secrets


def new_token():
    return "eym_" + secrets.token_urlsafe(32)


def token_key(token: str) -> str:
    """What is stored, instead of the token itself."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:40]


class Caller:
    """The token holder, and the mailbox reads the tools are allowed to make.

    The reads are handed in from the mailbox code rather than reimplemented here, so there
    is one definition of what a folder contains and one of what storage means.
    """

    def __init__(self, uid, email, reads):
        self.uid = uid
        self.email = email
        self._reads = reads

    def mails(self, folder, limit):
        return self._reads["mails"](self.uid, folder, limit)

    def search(self, query, limit):
        return self._reads["search"](self.uid, query, limit)

    def mail(self, mail_id):
        return self._reads["mail"](self.uid, mail_id)

    def folder_counts(self):
        return self._reads["folder_counts"](self.uid)

    def storage(self):
        return self._reads["storage"](self.uid)

    def draft(self, to, subject, body):
        return self._reads["draft"](self.uid, to, subject, body)

"""The action worker (V1c): it takes PersonalID's messages off the inbox into the database, processes
each once by its ID, and answers on the outbox after the commit (04 V1c; 07 §6.2-§6.4)."""

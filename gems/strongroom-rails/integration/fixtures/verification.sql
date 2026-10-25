SELECT json_build_object(
  'principals', (SELECT count(*) FROM users),
  'receipts', (SELECT count(*) FROM provisioning_bindings),
  'registrations', (SELECT count(*) FROM registration_bindings),
  'verified_registrations', (SELECT count(*) FROM registration_bindings b
    JOIN identities i ON i.id = b.identity_id WHERE i.state = 'Verified'),
  'upgraded_credentials', (SELECT count(*) FROM credentials WHERE secret_hash LIKE '$argon2id$%'),
  'upgrade_events', (SELECT count(*) FROM events WHERE event_type = 'PasswordHashUpgrade'),
  'rotations', (SELECT count(*) FROM events WHERE event_type = 'Rotate'),
  'live_sessions', (SELECT count(*) FROM sessions WHERE state = 'Issued')
);

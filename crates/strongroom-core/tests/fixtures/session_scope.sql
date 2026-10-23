-- Give the same synthetic principal access to a second audience so a lock-wait
-- scope regression cannot pass accidentally through an unrelated access denial.
INSERT INTO orgs (id, name)
VALUES ('00000000-0000-7000-8000-000000000011', 'Synthetic second audience');
INSERT INTO apps (id, org_id, name)
VALUES ('00000000-0000-7000-8000-000000000012',
        '00000000-0000-7000-8000-000000000011', 'Synthetic second app');
INSERT INTO accounts (user_id, org_id, state)
VALUES ('00000000-0000-7000-8000-000000000003',
        '00000000-0000-7000-8000-000000000011', 'Active');
INSERT INTO app_grants (user_id, app_id, state)
VALUES ('00000000-0000-7000-8000-000000000003',
        '00000000-0000-7000-8000-000000000012', 'Granted');

-- 02-grant-app-access.sql : lets the Function App's MANAGED IDENTITY into the database,
-- with only the permissions the API actually needs (least privilege).
-- Run after 01-schema.sql, in the Query editor, signed in as the Entra admin (you).
--
-- Replace rg-change-auditor below with your Function App's name if it is different.
-- (A system-assigned managed identity has the same name as its Function App.)

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'rg-change-auditor')
    CREATE USER [rg-change-auditor] FROM EXTERNAL PROVIDER;
GO

-- Tickets: full CRUD (the API is the system of record)
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.ChangeTickets TO [rg-change-auditor];

-- History and validation runs: APPEND-ONLY. The API can add and read rows but can never
-- UPDATE or DELETE them, so even a bug or a stolen admin key can't rewrite the audit trail.
GRANT SELECT, INSERT ON dbo.ChangeHistory  TO [rg-change-auditor];
GRANT SELECT, INSERT ON dbo.ValidationRuns TO [rg-change-auditor];
DENY  UPDATE, DELETE ON dbo.ChangeHistory  TO [rg-change-auditor];
DENY  UPDATE, DELETE ON dbo.ValidationRuns TO [rg-change-auditor];
GO

-- Evidence query for the report: shows exactly what the app identity can do
SELECT pr.name AS principal, pe.state_desc, pe.permission_name, OBJECT_NAME(pe.major_id) AS on_object
FROM sys.database_permissions pe
JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pr.name = 'rg-change-auditor'
ORDER BY on_object, pe.state_desc, pe.permission_name;
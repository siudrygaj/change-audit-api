-- 01-schema.sql : creates the Change Auditor tables in Azure SQL Database.
-- Run it once in the Azure portal: SQL database -> Query editor (sign in with Microsoft Entra).
-- Safe to re-run: every object is only created if it doesn't exist yet.
--
-- All timestamps are stored in UTC (DATETIME2). The API returns them with an explicit "Z".

------------------------------------------------------------------------------------------
-- 1) ChangeTickets : the current state of every change ticket (the CRUD resource)
------------------------------------------------------------------------------------------
IF OBJECT_ID('dbo.ChangeTickets', 'U') IS NULL
CREATE TABLE dbo.ChangeTickets (
    Id               UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_ChangeTickets PRIMARY KEY,  -- stable id used in URLs
    TicketId         NVARCHAR(20)     NOT NULL,   -- business key, e.g. CHG-10001 (stored upper-case, trimmed)
    [System]         NVARCHAR(100)    NOT NULL,
    [Description]    NVARCHAR(1000)   NOT NULL,
    ApprovedBy       NVARCHAR(100)    NOT NULL,
    DevelopedBy      NVARCHAR(100)    NOT NULL,
    DeployedBy       NVARCHAR(100)    NOT NULL,
    ApprovedAt       DATETIME2(0)     NOT NULL,   -- full timestamps (not dates) so same-day order is known
    DeployedAt       DATETIME2(0)     NOT NULL,
    Tested           BIT              NOT NULL,
    ControlResult    NVARCHAR(20)     NOT NULL CONSTRAINT CK_ChangeTickets_Result CHECK (ControlResult IN ('Compliant', 'Exception')),
    RiskRating       NVARCHAR(10)     NOT NULL CONSTRAINT CK_ChangeTickets_Risk CHECK (RiskRating IN ('Low', 'Medium', 'High')),
    ExceptionsJson   NVARCHAR(MAX)    NOT NULL CONSTRAINT CK_ChangeTickets_ExceptionsJson CHECK (ISJSON(ExceptionsJson) = 1),
    RulesVersion     NVARCHAR(30)     NOT NULL,   -- which rule set produced ControlResult
    Escalated        BIT              NOT NULL CONSTRAINT DF_ChangeTickets_Escalated DEFAULT (0),  -- set by /validate
    EscalatedOn      DATETIME2(0)     NULL,
    EscalationRunId  UNIQUEIDENTIFIER NULL,       -- which validation run escalated it (-> ValidationRuns)
    CreatedAt        DATETIME2(0)     NOT NULL,
    CreatedBy        NVARCHAR(100)    NOT NULL,
    UpdatedAt        DATETIME2(0)     NOT NULL,
    UpdatedBy        NVARCHAR(100)    NOT NULL,
    -- ATOMIC UNIQUENESS: the database itself refuses a second CHG-10001, even under a race.
    -- (The default Azure SQL collation is case-insensitive, so chg-10001 also collides.)
    CONSTRAINT UQ_ChangeTickets_TicketId UNIQUE (TicketId)
);
GO

-- The /validate rule filters on these three columns
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ChangeTickets_Escalation')
CREATE INDEX IX_ChangeTickets_Escalation ON dbo.ChangeTickets (ControlResult, Escalated, DeployedAt);
GO

------------------------------------------------------------------------------------------
-- 2) ChangeHistory : append-only audit trail of who changed what, and when
--    No foreign key to ChangeTickets on purpose: deleting a ticket must NOT delete its history.
------------------------------------------------------------------------------------------
IF OBJECT_ID('dbo.ChangeHistory', 'U') IS NULL
CREATE TABLE dbo.ChangeHistory (
    HistoryId        BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ChangeHistory PRIMARY KEY,
    TicketDbId       UNIQUEIDENTIFIER NOT NULL,
    TicketId         NVARCHAR(20)     NOT NULL,
    Action           NVARCHAR(20)     NOT NULL CONSTRAINT CK_ChangeHistory_Action CHECK (Action IN ('CREATE', 'UPDATE', 'DELETE', 'ESCALATE', 'PURGE')),
    Actor            NVARCHAR(100)    NOT NULL,   -- which API key made the change (e.g. analyst-api-key)
    ActorRole        NVARCHAR(20)     NOT NULL,
    OccurredAt       DATETIME2(0)     NOT NULL,
    OperationId      NVARCHAR(64)     NULL,       -- App Insights operation_Id -> jump to the exact request
    ValidationRunId  UNIQUEIDENTIFIER NULL,
    ChangedFields    NVARCHAR(400)    NULL,
    BeforeJson       NVARCHAR(MAX)    NULL CONSTRAINT CK_ChangeHistory_Before CHECK (BeforeJson IS NULL OR ISJSON(BeforeJson) = 1),
    AfterJson        NVARCHAR(MAX)    NULL CONSTRAINT CK_ChangeHistory_After CHECK (AfterJson IS NULL OR ISJSON(AfterJson) = 1)
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_ChangeHistory_Ticket')
CREATE INDEX IX_ChangeHistory_Ticket ON dbo.ChangeHistory (TicketDbId, HistoryId);
GO

------------------------------------------------------------------------------------------
-- 3) ValidationRuns : one row per PATCH /api/changes/validate run
------------------------------------------------------------------------------------------
IF OBJECT_ID('dbo.ValidationRuns', 'U') IS NULL
CREATE TABLE dbo.ValidationRuns (
    RunId            UNIQUEIDENTIFIER NOT NULL CONSTRAINT PK_ValidationRuns PRIMARY KEY,
    RunAt            DATETIME2(0)     NOT NULL,
    RuleName         NVARCHAR(60)     NOT NULL,
    ThresholdDays    INT              NOT NULL,
    EvaluatedCount   INT              NOT NULL,
    UpdatedCount     INT              NOT NULL,
    Actor            NVARCHAR(100)    NOT NULL,
    ActorRole        NVARCHAR(20)     NOT NULL,
    OperationId      NVARCHAR(64)     NULL
);
GO

-- Quick check: should list the three tables
SELECT name, create_date FROM sys.tables ORDER BY name;
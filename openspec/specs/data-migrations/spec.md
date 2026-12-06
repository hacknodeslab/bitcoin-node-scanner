# data-migrations Specification

## Purpose

Manages the database schema lifecycle and data loading: an Alembic-based migration system creates and versions the schema, applies migrations safely, and supports importing scanner JSON output into the database.

## Requirements

### Requirement: Schema migration system

The system SHALL use Alembic to manage database schema migrations.

#### Scenario: Initialize the migration system
- **WHEN** `alembic init` runs for the first time
- **THEN** a `migrations/` directory is created with the Alembic configuration

#### Scenario: Create an automatic migration
- **WHEN** SQLAlchemy models are modified
- **THEN** `alembic revision --autogenerate` creates a migration script with the detected changes

#### Scenario: Apply pending migrations
- **WHEN** `alembic upgrade head` runs
- **THEN** all pending migrations are applied in chronological order

#### Scenario: Revert a migration
- **WHEN** `alembic downgrade -1` runs
- **THEN** the last applied migration is reverted

### Requirement: Initial schema creation

The system SHALL create the initial database schema via a migration.

#### Scenario: Create initial tables
- **WHEN** the initial migration is applied to an empty database
- **THEN** the following tables are created: nodes, scans, scan_nodes, vulnerabilities, node_vulnerabilities

#### Scenario: Create performance indexes
- **WHEN** tables are created
- **THEN** indexes are created on: nodes.ip, nodes.last_seen, nodes.country_code, scans.timestamp

#### Scenario: Verify referential integrity
- **WHEN** tables are created
- **THEN** foreign keys are defined with ON DELETE CASCADE where appropriate

### Requirement: JSON data import

The system SHALL allow importing historical data from existing JSON files.

#### Scenario: Import a JSON node file
- **WHEN** `python -m src.database import path/to/nodes.json` runs
- **THEN** nodes are parsed from the JSON and inserted into the database with deduplication

#### Scenario: Import a scans directory
- **WHEN** `python -m src.database import-dir output/` runs
- **THEN** every JSON file in the directory is processed, creating scan sessions

#### Scenario: Handle duplicates on import
- **WHEN** JSON is imported with nodes that already exist
- **THEN** mutable fields are updated and the original first_seen is preserved

#### Scenario: Report import progress
- **WHEN** a data import runs
- **THEN** a progress bar and final statistics are shown (imported, updated, errors)

### Requirement: Migration safety

The system SHALL guarantee safety in production migrations.

#### Scenario: Migration with prior verification
- **WHEN** a migration runs in production
- **THEN** a recent backup is verified to exist before proceeding

#### Scenario: Transactional migration
- **WHEN** a migration fails mid-run
- **THEN** an automatic rollback leaves the database in its previous state

#### Scenario: Migration logging
- **WHEN** a migration is applied
- **THEN** it is recorded in the alembic_version table with timestamp and checksum

### Requirement: Schema version tracking

The system SHALL track the current schema version.

#### Scenario: Query schema version
- **WHEN** `alembic current` runs
- **THEN** the identifier of the currently applied migration is shown

#### Scenario: Check for pending migrations
- **WHEN** the application starts
- **THEN** pending migrations are checked for and a warning is shown if any exist

#### Scenario: Migration history
- **WHEN** `alembic history` runs
- **THEN** the full migration list is shown with status (applied/pending)

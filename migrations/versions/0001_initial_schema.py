"""Initial PostgreSQL schema for NetPulse."""

from alembic import op

revision = '0001_initial'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.execute(open('deploy/postgres/init.sql', encoding='utf-8').read())


def downgrade():
    for table in (
        'auth_sessions', 'auth_blocks', 'ai_predictions', 'security_log',
        'alerts', 'traces', 'pings', 'traffic',
    ):
        op.execute(f'DROP TABLE IF EXISTS {table}')

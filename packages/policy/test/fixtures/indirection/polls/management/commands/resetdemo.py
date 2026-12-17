import subprocess

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Reset the demo database"

    def handle(self, *args, **options):
        subprocess.run(["npx", "prisma", "db", "push", "--force-reset"], check=True)

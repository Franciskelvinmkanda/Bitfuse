from decimal import Decimal

from django.db import migrations


def set_current_buy_rate(apps, schema_editor):
    Rate = apps.get_model("accounts", "Rate")
    latest_rate = Rate.objects.order_by("-updated_at", "-pk").first()

    if latest_rate and latest_rate.buy_rate == Decimal("4900.00"):
        return

    Rate.objects.create(
        buy_rate=Decimal("4900.00"),
        sell_rate=latest_rate.sell_rate if latest_rate else Decimal("4050.00"),
        buy_fee_percent=latest_rate.buy_fee_percent if latest_rate else Decimal("1.00"),
        sell_fee_percent=latest_rate.sell_fee_percent if latest_rate else Decimal("1.00"),
    )


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0010_phoneotp_last_sent_at_phoneotp_provider_batch_id_and_more"),
    ]

    operations = [
        migrations.RunPython(set_current_buy_rate, migrations.RunPython.noop),
    ]

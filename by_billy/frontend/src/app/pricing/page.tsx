"use client";

import PageShell from "@/components/PageShell";
import { Card } from "@/components/ui";
import { PriceTagIcon } from "@/components/icons";
import { useLanguage } from "@/lib/language-context";
import dictionary from "@/lib/dictionary";

const d = dictionary.pricing;

export default function PricingPage() {
  const { t } = useLanguage();
  return (
    <PageShell title={t(d.title)} subtitle={t(d.subtitle)} icon={PriceTagIcon}>
      <div className="grid gap-5 md:grid-cols-2">
        {d.plans.map((plan) => (
          <Card key={plan.name} className="flex h-full flex-col">
            <h2 className="text-sm font-semibold tracking-wide text-accent">{plan.name}</h2>
            <p className="mt-3 text-2xl font-semibold">{t(plan.price)}
              <span className="text-sm font-normal text-muted"> {t(d.perMonth)}</span>
            </p>
            <p className="mt-2 text-muted">{t(plan.tagline)}</p>
            <ul className="my-5 space-y-2">
              {plan.features.map((f) => (
                <li key={f.ru} className="flex gap-2">
                  <span aria-hidden className="text-ok">✓</span>
                  <span>{t(f)}</span>
                </li>
              ))}
            </ul>
            <div className="mt-auto rounded-xl border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
              <p className="font-semibold">{t(d.planned)}</p>
              <p>{t(plan.next)}</p>
            </div>
          </Card>
        ))}
      </div>
    </PageShell>
  );
}

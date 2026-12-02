package main

import "testing"

func TestAccountWorkerPlan(t *testing.T) {
	cases := []struct {
		name                       string
		requested, perHash, hashes int
		wantTotal, wantGroupSize   int
	}{
		{"по умолчанию 8 на 5 ссылок", 40, 8, 5, 40, 8},
		{"просят больше квоты", 162, 8, 5, 40, 8},
		{"максимум 10 на ссылку", 60, 10, 6, 60, 10},
		{"больше 10 на ссылку не даём", 100, 15, 3, 30, 10},
		{"старое приложение без флага", 4, 0, 2, 4, 8},
		{"одна ссылка", 50, 8, 1, 8, 8},
		{"меньше одной ссылки", 3, 3, 1, 3, 3},
		{"ноль потоков", 0, 8, 3, 1, 8},
		{"нет хешей", 20, 8, 0, 8, 8},
		{"отрицательное на ссылку", 9, -1, 2, 9, 8},
	}
	for _, c := range cases {
		total, size := accountWorkerPlan(c.requested, c.perHash, c.hashes)
		if total != c.wantTotal || size != c.wantGroupSize {
			t.Errorf("%s: accountWorkerPlan(%d, %d, %d) = (%d, %d), want (%d, %d)",
				c.name, c.requested, c.perHash, c.hashes, total, size, c.wantTotal, c.wantGroupSize)
		}
		// Квота: групп не больше, чем ссылок, и ни одна группа не больше 10.
		groups := (total + size - 1) / size
		hashes := c.hashes
		if hashes < 1 {
			hashes = 1
		}
		if groups > hashes || size > accountMaxWorkersPerHash {
			t.Errorf("%s: %d групп по %d на %d ссылок — превышение квоты", c.name, groups, size, hashes)
		}
	}
}

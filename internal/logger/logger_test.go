package logger

import (
	"fmt"
	"testing"

	"github.com/TsaH0/ouroboros/internal/model"
	"github.com/TsaH0/ouroboros/internal/query"
)

func TestRingEvictsOldestAndFilters(t *testing.T) {
	l := New(3)
	for i := 0; i < 5; i++ {
		src := model.SourceProxy
		if i%2 == 1 {
			src = model.SourceRepeater
		}
		l.Add(&model.Flow{ID: fmt.Sprint(i), Source: src, Request: &model.Message{Method: "GET", URL: "http://a/"}})
	}
	all := l.Entries(nil)
	if len(all) != 3 || all[0].ID != "2" || all[2].ID != "4" || l.Total() != 5 || l.Len() != 3 {
		t.Fatalf("%+v", all)
	}
	rep := l.Entries(query.MustParse("source:repeater"))
	if len(rep) != 1 || rep[0].ID != "3" {
		t.Fatalf("%+v", rep)
	}
	l.Clear()
	if l.Len() != 0 || len(l.Entries(nil)) != 0 {
		t.Fatal("clear")
	}
}

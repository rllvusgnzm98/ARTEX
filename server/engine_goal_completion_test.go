package server

import (
	"errors"
	"testing"
)

func TestDirectIntentCompletionSummary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		goals map[string]int
		err   error
		want  string
	}{
		{name: "all met", goals: map[string]int{"met": 2}, want: "目标已全部达成，直投意图已执行完毕，任务结束"},
		{name: "blocked and partial", goals: map[string]int{"met": 1, "blocked": 2, "partial": 1},
			want: "目标已收口（达成 1、受阻 2、部分达成 1、放弃 0），直投意图已执行完毕，任务结束"},
		{name: "abandoned", goals: map[string]int{"abandoned": 1},
			want: "目标已收口（达成 0、受阻 0、部分达成 0、放弃 1），直投意图已执行完毕，任务结束"},
		{name: "no goals", want: "直投意图已执行完毕，任务结束"},
		{name: "lookup failed", goals: map[string]int{"met": 1}, err: errors.New("lookup failed"), want: "直投意图已执行完毕，任务结束"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := directIntentCompletionSummary(tc.goals, tc.err); got != tc.want {
				t.Errorf("summary = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGoalDispositionCompletionSummary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		goals map[string]int
		err   error
		want  string
	}{
		{name: "all met", goals: map[string]int{"met": 2}, want: "目标已全部达成，任务结束"},
		{name: "blocked and partial", goals: map[string]int{"met": 0, "blocked": 1, "partial": 1},
			want: "目标已收口（达成 0、受阻 1、部分达成 1、放弃 0），任务结束"},
		{name: "abandoned", goals: map[string]int{"abandoned": 1},
			want: "目标已收口（达成 0、受阻 0、部分达成 0、放弃 1），任务结束"},
		{name: "no goals", want: "所有目标已收口，任务结束"},
		{name: "lookup failed", goals: map[string]int{"met": 1}, err: errors.New("lookup failed"), want: "所有目标已收口，任务结束"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := goalDispositionCompletionSummary(tc.goals, tc.err); got != tc.want {
				t.Errorf("summary = %q, want %q", got, tc.want)
			}
		})
	}
}

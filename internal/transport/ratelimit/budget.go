package ratelimit

import (
	"errors"
	"sync"
)

var (
	// ErrProgramBudgetExhausted dikembalikan saat kuota request program habis.
	ErrProgramBudgetExhausted = errors.New("budget request program habis")
	// ErrRunBudgetExhausted dikembalikan saat kuota request total run habis.
	ErrRunBudgetExhausted = errors.New("budget request global run habis")
)

// BudgetConfig membatasi total request per program dan per run secara ketat.
type BudgetConfig struct {
	MaxPerProgram int
	MaxGlobal     int
}

// BudgetSnapshot adalah potret penggunaan budget program tertentu dan total run.
type BudgetSnapshot struct {
	ProgramUsed  int
	ProgramLimit int
	GlobalUsed   int
	GlobalLimit  int
}

// Budget memesan kuota request secara atomik agar goroutine paralel tidak melewati batas.
type Budget struct {
	mu            sync.Mutex
	maxPerProgram int
	maxGlobal     int
	perProgram    map[string]int
	total         int
}

// NewBudget membuat pelacak budget request dengan nilai default aman bila nol.
func NewBudget(cfg BudgetConfig) *Budget {
	maxProg := cfg.MaxPerProgram
	if maxProg < 1 {
		maxProg = 1000
	}
	maxGlob := cfg.MaxGlobal
	if maxGlob < 1 {
		maxGlob = 5000
	}
	return &Budget{
		maxPerProgram: maxProg,
		maxGlobal:     maxGlob,
		perProgram:    make(map[string]int),
	}
}

// Reserve memesan 1 slot request untuk program; gagal jika kuota global atau program habis.
func (b *Budget) Reserve(program string) error {
	pKey := normalizeKey(program)

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.total >= b.maxGlobal {
		return ErrRunBudgetExhausted
	}
	if b.perProgram[pKey] >= b.maxPerProgram {
		return ErrProgramBudgetExhausted
	}
	b.total++
	b.perProgram[pKey]++
	return nil
}

// Refund mengembalikan 1 slot bila permintaan dibatalkan sebelum dikirim ke jaringan.
func (b *Budget) Refund(program string) {
	pKey := normalizeKey(program)

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.total > 0 {
		b.total--
	}
	if cur := b.perProgram[pKey]; cur > 0 {
		if cur == 1 {
			delete(b.perProgram, pKey)
		} else {
			b.perProgram[pKey] = cur - 1
		}
	}
}

// Snapshot mengambil angka penggunaan saat ini untuk program dan global.
func (b *Budget) Snapshot(program string) BudgetSnapshot {
	pKey := normalizeKey(program)

	b.mu.Lock()
	defer b.mu.Unlock()

	return BudgetSnapshot{
		ProgramUsed:  b.perProgram[pKey],
		ProgramLimit: b.maxPerProgram,
		GlobalUsed:   b.total,
		GlobalLimit:  b.maxGlobal,
	}
}

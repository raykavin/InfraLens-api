package entity

import (
	"time"

	"gorm.io/gorm"
)

// BaseModel is embedded by soft-deletable entities.
type BaseModel struct {
	ID        uint `gorm:"primaryKey"`
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt gorm.DeletedAt `gorm:"index"`
}

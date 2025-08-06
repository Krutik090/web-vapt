package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func init() {
	// Ensure the tool runs from the correct directory
	if err := ensureCorrectDirectory(); err != nil {
		log.Printf("Warning: %v", err)
	}
}

func ensureCorrectDirectory() error {
	// Check if we're in the right directory by looking for essential files
	requiredFiles := []string{"main.go", "build.sh", "README.md"}
	
	for _, file := range requiredFiles {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			// Try to find the correct directory
			wd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("could not get working directory: %v", err)
			}
			
			return fmt.Errorf("essential files not found in %s - ensure you're in the correct project directory", wd)
		}
	}
	
	return nil
}
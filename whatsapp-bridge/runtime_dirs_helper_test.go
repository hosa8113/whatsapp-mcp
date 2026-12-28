package main

// prepareRuntimeDirsAndFiles runs both preparation steps without the session
// lock, for tests of the directory and file checks themselves.
func prepareRuntimeDirsAndFiles(d RuntimeDirs) (*preparedDirs, []string, error) {
	p, warnings, err := prepareRuntimeDirs(d)
	if err != nil {
		return nil, warnings, err
	}
	w, err := p.prepareDatabaseFiles()
	warnings = append(warnings, w...)
	if err != nil {
		p.Close()
		return nil, warnings, err
	}
	return p, warnings, nil
}

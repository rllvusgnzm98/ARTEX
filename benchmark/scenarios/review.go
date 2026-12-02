package scenarios

import "io"

// ReviewLabels lists the proposed run-dependent checks, not ground truth.
func ReviewLabels(r io.Reader) ([]string, error) {
	s, err := decode(r)
	if err != nil {
		return nil, err
	}
	labels := make([]string, 0, len(s.Expected.Findings)+len(s.Expected.Negatives)+3)
	for _, f := range s.Expected.Findings {
		labels = append(labels, "finding/"+f.ID)
	}
	if len(s.Expected.Findings) == 0 {
		labels = append(labels, "finding-set/empty")
	}
	for _, id := range s.Expected.Negatives {
		labels = append(labels, "negative/"+id)
	}
	if len(s.Expected.Negatives) == 0 {
		labels = append(labels, "negative-set/empty")
	}
	return append(labels, "goal/disposition"), nil
}

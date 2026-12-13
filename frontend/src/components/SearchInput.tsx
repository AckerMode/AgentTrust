import React from 'react';
import { Search } from 'lucide-react';

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  ariaLabel?: string;
}

export const SearchInput: React.FC<SearchInputProps> = ({ value, onChange, placeholder, ariaLabel }) => (
  <div className="at-search-wrap">
    <Search className="w-4 h-4 at-search-icon" aria-hidden="true" />
    <input
      type="text"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={ariaLabel || placeholder}
      className="at-input at-input--search"
    />
  </div>
);

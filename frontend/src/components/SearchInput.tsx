import React from 'react';
import { Search } from 'lucide-react';

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  ariaLabel?: string;
  variant?: 'default' | 'topo';
}

export const SearchInput: React.FC<SearchInputProps> = ({
  value,
  onChange,
  placeholder,
  ariaLabel,
  variant = 'default',
}) => {
  const isTopo = variant === 'topo';
  return (
    <div className="at-search-wrap">
      <Search
        className={`w-4 h-4 at-search-icon ${isTopo ? 'at-topo-search-icon' : ''}`}
        aria-hidden="true"
      />
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel || placeholder}
        className={isTopo ? 'at-topo-input at-topo-input--search' : 'at-input at-input--search'}
      />
    </div>
  );
};

#!/bin/bash

# Script to find folders containing a word and substitute it with another word

if [ $# -lt 3 ]; then
    echo "Usage: $0 <search_path> <word_to_find> <word_to_replace>"
    echo "Example: $0 /home/user/folders old_name new_name"
    exit 1
fi

search_path="$1"
word_to_find="$2"
word_to_replace="$3"

if [ ! -d "$search_path" ]; then
    echo "Error: Directory '$search_path' does not exist"
    exit 1
fi

# Find all directories containing the word and rename them
find "$search_path" -type d -name "*${word_to_find}*" | while read -r dir; do
    new_dir="${dir//${word_to_find}/${word_to_replace}}"
    if [ "$dir" != "$new_dir" ]; then
        mv "$dir" "$new_dir"
        echo "Renamed: $dir -> $new_dir"
    fi
done

echo "Done!"

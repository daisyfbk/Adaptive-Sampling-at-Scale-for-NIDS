#!/bin/bash

if [[ $# -ne 3 ]]; then
    echo "Usage: $0 <folder_to_run> <original_name> <new_name>"
    exit 1
fi

folder_to_run=$1
cd $folder_to_run

echo "Renaming folders in $folder_to_run from $2 to $3"

find ~+ -depth -type d -iname "$2" -exec bash -c 'mv {} $(dirname {})/'$3'' -- {} \;

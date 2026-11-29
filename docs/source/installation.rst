Installation
============

Prerequisites
-------------

- Python 3.13 or higher
- Git
- Docker (only if using the Docker-based installation)

Installing via Pip (Recommended)
--------------------------------

The easiest way to install ReconGraph is directly from PyPI:

.. code-block:: bash

   pip install recongraph


Installing from Source
----------------------

Alternatively, you can install the latest development version by cloning the repository. We recommend using a virtual environment (like Anaconda or venv) to manage dependencies.

Step 1: Set up Environment (Optional but Recommended)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Using Anaconda:

.. code-block:: bash

   conda create -n recongraph python
   conda activate recongraph

Or using venv (recommended):

.. code-block:: bash

   python -m venv venv
   # Windows
   vocab\Scripts\activate
   # Linux/Mac
   source venv/bin/activate

Step 2: Clone the Repository
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: bash

   git clone https://github.com/forensic-timeline/recongraph.git

Step 3: Install Dependencies
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Navigate to the project directory and install the package in editable mode:

.. code-block:: bash

   cd recongraph
   pip install -e .

Step 4: Verify Installation
^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: bash

   python -c "import recongraph; print(recongraph.__version__)"

If successful, this will print the version number.

Step 5: Download Sigma Rules
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

ReconGraph requires a collection of Sigma rules to detect events.

.. code-block:: bash

   git clone https://github.com/SigmaHQ/sigma.git sigma_rules

The ``sigma_rules`` directory will now contain thousands of rules (e.g., in ``rules/``) that you can pass to ReconGraph using the ``-r`` or ``--rules`` argument.


Installing via Docker
---------------------

Using Docker is the easiest way to run ReconGraph in a fully isolated environment — no Python installation is required on your host machine.

.. note::

   Make sure `Docker <https://docs.docker.com/get-docker/>`_ is installed and running before proceeding.

How the image works
^^^^^^^^^^^^^^^^^^^

The Dockerfile uses a **multi-stage build** strategy:

1. Both stages start from ``python:3.14.4-slim``, pinned by digest: the Python version ReconGraph is tested with.
2. A **builder** stage builds wheels of ReconGraph and of its dependencies at the versions in ``requirements-lock.txt``.
   ``drain3`` is published only as source and is built here; every other dependency must be a published wheel.
3. A **runtime** stage installs only those wheels.

The image contains **no Sigma rules** and does not set ``SIGMA_RULES_PATH``. Mount a rules folder and pass it with
``-r`` (Step 3), so that every run states which rules it used.

Step 1: Build the image
^^^^^^^^^^^^^^^^^^^^^^^

Run the following command from the project root directory (where the ``Dockerfile`` is located):

.. code-block:: bash

   docker build -t recongraph .

This command tags the resulting image as ``recongraph``.

Step 2: Prepare your data directory
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Create a local folder to hold your input log file(s). Output files will also be written here:

.. code-block:: bash

   mkdir data

Place your Plaso CSV file (e.g., ``forensic_timeline.csv``) inside this ``data/`` folder.

Step 3: Run the container
^^^^^^^^^^^^^^^^^^^^^^^^^

Mount your ``data/`` folder and your rules folder (downloaded as in Step 5 of *Installing from Source* above) into the
container with the ``-v`` flag, and pass the rules with ``-r``:

.. code-block:: bash

   # Linux / macOS
   docker run --rm -u "$(id -u):$(id -g)" \
     -v "$(pwd)/data:/app/data" \
     -v "$(pwd)/sigma_rules/rules:/rules:ro" \
     recongraph -f forensic_timeline.csv -r /rules

   # Windows (Command Prompt)
   docker run --rm -v "%cd%\data:/app/data" -v "%cd%\sigma_rules\rules:/rules:ro" recongraph -f forensic_timeline.csv -r /rules

   # Windows (PowerShell)
   docker run --rm -v "${PWD}\data:/app/data" -v "${PWD}\sigma_rules\rules:/rules:ro" recongraph -f forensic_timeline.csv -r /rules

.. note::

   - ``--rm`` removes the container automatically after it finishes.
   - The first ``-v`` flag maps your local ``data/`` folder to ``/app/data`` inside the container, which is the working directory.
     All generated output files will appear in your local ``data/`` folder.
   - The second ``-v`` flag maps your rules folder to ``/rules``, read-only (``:ro``). ``recongraph_meta.json`` records
     the rules path as seen in the container (``/rules``).
   - On Linux, ``-u "$(id -u):$(id -g)"`` runs the container as your user, so the output files belong to you instead of
     ``root``.
   - Without ``-r``, ReconGraph runs without Sigma rules, as it does outside Docker.
